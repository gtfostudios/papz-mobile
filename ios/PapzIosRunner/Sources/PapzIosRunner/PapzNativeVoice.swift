import AVFoundation
import Foundation
#if canImport(Speech)
import Speech
#endif

/// Result returned by offline Apple on-device TTS synthesis.
public struct PapzTtsResult {
    public let wavData: Data
    public let sampleRate: Int
    public let durationMs: Int
    public let engine: String
}

/// Result returned by offline Apple on-device STT transcription.
public struct PapzSttResult {
    public let transcript: String
    public let engine: String
    public let confidence: Float?
}

public enum PapzVoiceError: LocalizedError {
    case emptyInput
    case inputTooLong(Int)
    case audioEncodingFailed(String)
    case recognizerUnavailable(String)
    case transcriptionFailed(String)

    public var errorDescription: String? {
        switch self {
        case .emptyInput:
            return "input text or audio buffer is empty"
        case .inputTooLong(let limit):
            return "input text exceeds maximum length of \(limit) characters"
        case .audioEncodingFailed(let msg):
            return "offline WAV encoding failed: \(msg)"
        case .recognizerUnavailable(let msg):
            return "on-device speech recognizer unavailable: \(msg)"
        case .transcriptionFailed(let msg):
            return "on-device transcription failed: \(msg)"
        }
    }
}

/// Clean-room Apple on-device voice engine for Papz iOS QA automation.
///
/// Key invariants:
/// - **Offline TTS (zero microphone permission):** Uses `AVSpeechSynthesizer.write(_:toBufferCallback:)`
///   serialized on a dedicated queue so concurrent requests never race on the shared synthesizer,
///   capturing synthesized PCM buffers directly in memory into a 16-bit PCM RIFF/WAVE payload.
/// - **Offline STT (zero microphone permission):** Uses `@available(iOS 26.0, *)` `SpeechAnalyzer`
///   with `SpeechTranscriber` on Xcode 26+ / iOS 26+ (`#if compiler(>=6.2)`), falling back cleanly
///   to iOS 13–25 (and pre-Xcode-26 SDK builds) `SFSpeechURLRecognitionRequest` with
///   `requiresOnDeviceRecognition = true`.
public final class PapzNativeVoice {
    private static let maxTtsCharacters = 4096
    private static let ttsTimeoutSeconds: TimeInterval = 30.0

    private let synthesizer = AVSpeechSynthesizer()
    private let ttsQueue = DispatchQueue(label: "com.gtfostudios.papz.ios.voice.tts")

    public init() {}

    /// Synthesizes `text` offline into a 16-bit mono/interleaved PCM WAV buffer with zero mic access.
    public func synthesizeWav(
        text: String,
        language: String? = nil,
        rate: Float? = nil,
        completion: @escaping (Result<PapzTtsResult, Error>) -> Void
    ) {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            completion(.failure(PapzVoiceError.emptyInput))
            return
        }
        guard trimmed.count <= Self.maxTtsCharacters else {
            completion(.failure(PapzVoiceError.inputTooLong(Self.maxTtsCharacters)))
            return
        }

        // Serialize AVSpeechSynthesizer.write calls so overlapping HTTP requests cannot race.
        ttsQueue.async { [weak self] in
            guard let self = self else {
                completion(.failure(PapzVoiceError.audioEncodingFailed("voice engine deallocated")))
                return
            }

            let utterance = AVSpeechUtterance(string: trimmed)
            if let lang = language, !lang.isEmpty, let voice = AVSpeechSynthesisVoice(language: lang) {
                utterance.voice = voice
            }
            if let customRate = rate, customRate.isFinite {
                utterance.rate = max(AVSpeechUtteranceMinimumSpeechRate, min(customRate, AVSpeechUtteranceMaximumSpeechRate))
            }

            var pcm16Samples = Data()
            var detectedSampleRate = 22_050
            var detectedChannels = 1
            var finished = false
            let stateLock = NSLock()
            let doneSem = DispatchSemaphore(value: 0)

            // `AVSpeechSynthesizer.write(_:toBufferCallback:)` renders buffers offline with zero
            // playback and zero microphone entitlement. An empty buffer (frameLength == 0) signals completion.
            self.synthesizer.write(utterance) { buffer in
                autoreleasepool {
                    stateLock.lock()
                    if finished {
                        stateLock.unlock()
                        return
                    }

                    guard let pcmBuffer = buffer as? AVAudioPCMBuffer else {
                        stateLock.unlock()
                        return
                    }

                    if pcmBuffer.frameLength == 0 {
                        finished = true
                        let finalPcm = pcm16Samples
                        let finalRate = detectedSampleRate
                        let finalChannels = detectedChannels
                        stateLock.unlock()

                        let wav = Self.wrapPcm16AsWav(
                            pcmData: finalPcm,
                            sampleRate: finalRate,
                            channels: finalChannels
                        )
                        let frameCount = finalPcm.count / max(finalChannels * 2, 2)
                        let durationMs = finalRate > 0 ? (frameCount * 1000) / finalRate : 0
                        completion(.success(PapzTtsResult(
                            wavData: wav,
                            sampleRate: finalRate,
                            durationMs: durationMs,
                            engine: "AVSpeechSynthesizer.write"
                        )))
                        doneSem.signal()
                        return
                    }

                    detectedSampleRate = Int(pcmBuffer.format.sampleRate.rounded())
                    detectedChannels = Int(pcmBuffer.format.channelCount)
                    Self.appendPcm16(from: pcmBuffer, into: &pcm16Samples)
                    stateLock.unlock()
                }
            }

            let waitResult = doneSem.wait(timeout: .now() + Self.ttsTimeoutSeconds)
            if waitResult == .timedOut {
                var shouldReportTimeout = false
                stateLock.lock()
                if !finished {
                    finished = true
                    shouldReportTimeout = true
                }
                stateLock.unlock()
                if shouldReportTimeout {
                    self.synthesizer.stopSpeaking(at: .immediate)
                    completion(.failure(PapzVoiceError.audioEncodingFailed("AVSpeechSynthesizer.write timed out")))
                }
            }
        }
    }

    /// Transcribes offline WAV bytes completely on-device without microphone permissions.
    public func transcribeWav(
        wavData: Data,
        localeIdentifier: String? = nil,
        completion: @escaping (Result<PapzSttResult, Error>) -> Void
    ) {
        guard !wavData.isEmpty else {
            completion(.failure(PapzVoiceError.emptyInput))
            return
        }

        let tempUrl = FileManager.default.temporaryDirectory
            .appendingPathComponent("papz-stt-\(UUID().uuidString).wav")
        do {
            try wavData.write(to: tempUrl, options: .atomic)
        } catch {
            completion(.failure(PapzVoiceError.audioEncodingFailed(error.localizedDescription)))
            return
        }

        let locale = localeIdentifier.flatMap { $0.isEmpty ? nil : Locale(identifier: $0) } ?? Locale(identifier: "en-US")

        #if canImport(Speech)
        // `SpeechAnalyzer` / `SpeechTranscriber` only ship in the iOS 26 / macOS 26 SDK (Xcode 26 / Swift 6.2+).
        #if compiler(>=6.2)
        if #available(iOS 26.0, macOS 26.0, *) {
            Task {
                defer { try? FileManager.default.removeItem(at: tempUrl) }
                do {
                    let result = try await Self.transcribeWithSpeechAnalyzer(fileUrl: tempUrl, locale: locale)
                    completion(.success(result))
                } catch {
                    completion(.failure(error))
                }
            }
            return
        }
        #endif

        // iOS 13–25 fallback (and pre-Xcode-26 SDK builds): file-based on-device recognition
        // (`requiresOnDeviceRecognition = true`) requires zero microphone permission.
        Self.transcribeWithLegacyOnDeviceRecognizer(fileUrl: tempUrl, locale: locale) { result in
            try? FileManager.default.removeItem(at: tempUrl)
            completion(result)
        }
        #else
        try? FileManager.default.removeItem(at: tempUrl)
        completion(.failure(PapzVoiceError.recognizerUnavailable("Speech framework not available on this platform")))
        #endif
    }

    // MARK: - iOS 26+ SpeechAnalyzer / SpeechTranscriber

    #if canImport(Speech)
    #if compiler(>=6.2)
    @available(iOS 26.0, macOS 26.0, *)
    private static func transcribeWithSpeechAnalyzer(
        fileUrl: URL,
        locale: Locale
    ) async throws -> PapzSttResult {
        let transcriber = SpeechTranscriber(locale: locale, preset: .transcription)
        let analyzer = SpeechAnalyzer(modules: [transcriber])
        let audioFile = try AVAudioFile(forReading: fileUrl)

        async let collected: String = {
            var pieces: [String] = []
            for try await res in transcriber.results {
                if res.isFinal {
                    pieces.append(String(res.text.characters))
                }
            }
            return pieces.joined(separator: " ").trimmingCharacters(in: .whitespacesAndNewlines)
        }()

        try await analyzer.start(inputAudioFile: audioFile, finishAfterFile: true)
        let transcript = try await collected
        return PapzSttResult(
            transcript: transcript,
            engine: "SpeechAnalyzer",
            confidence: nil
        )
    }
    #endif

    // MARK: - iOS 13–25 On-Device SFSpeechURLRecognitionRequest Fallback

    private static func transcribeWithLegacyOnDeviceRecognizer(
        fileUrl: URL,
        locale: Locale,
        completion: @escaping (Result<PapzSttResult, Error>) -> Void
    ) {
        guard let recognizer = SFSpeechRecognizer(locale: locale), recognizer.isAvailable else {
            completion(.failure(PapzVoiceError.recognizerUnavailable("SFSpeechRecognizer unavailable for \(locale.identifier)")))
            return
        }
        guard recognizer.supportsOnDeviceRecognition else {
            completion(.failure(PapzVoiceError.recognizerUnavailable("on-device speech model not installed for \(locale.identifier)")))
            return
        }

        let request = SFSpeechURLRecognitionRequest(url: fileUrl)
        request.requiresOnDeviceRecognition = true
        request.shouldReportPartialResults = false

        var completed = false
        let completionLock = NSLock()
        recognizer.recognitionTask(with: request) { result, error in
            completionLock.lock()
            if completed {
                completionLock.unlock()
                return
            }
            if let err = error {
                completed = true
                completionLock.unlock()
                completion(.failure(PapzVoiceError.transcriptionFailed(err.localizedDescription)))
                return
            }
            if let res = result, res.isFinal {
                completed = true
                completionLock.unlock()
                let text = res.bestTranscription.formattedString
                let conf = res.bestTranscription.segments.last?.confidence
                completion(.success(PapzSttResult(
                    transcript: text,
                    engine: "SFSpeechURLRecognitionRequest(on-device)",
                    confidence: conf
                )))
                return
            }
            completionLock.unlock()
        }
    }
    #endif

    // MARK: - PCM -> RIFF/WAVE Helpers

    private static func appendPcm16(from buffer: AVAudioPCMBuffer, into out: inout Data) {
        let frames = Int(buffer.frameLength)
        let channels = Int(buffer.format.channelCount)
        if let int16Ptr = buffer.int16ChannelData {
            for f in 0..<frames {
                for ch in 0..<channels {
                    var sample = int16Ptr[ch][f].littleEndian
                    withUnsafeBytes(of: &sample) { out.append(contentsOf: $0) }
                }
            }
        } else if let floatPtr = buffer.floatChannelData {
            for f in 0..<frames {
                for ch in 0..<channels {
                    let clamped = max(-1.0, min(1.0, floatPtr[ch][f]))
                    var sample = Int16(clamped * Float(Int16.max)).littleEndian
                    withUnsafeBytes(of: &sample) { out.append(contentsOf: $0) }
                }
            }
        }
    }

    private static func wrapPcm16AsWav(pcmData: Data, sampleRate: Int, channels: Int) -> Data {
        let bitsPerSample: UInt16 = 16
        let ch = UInt16(max(channels, 1))
        let sr = UInt32(max(sampleRate, 8000))
        let byteRate = sr * UInt32(ch) * UInt32(bitsPerSample / 8)
        let blockAlign = ch * (bitsPerSample / 8)
        let dataSize = UInt32(pcmData.count)
        let riffSize = 36 + dataSize

        var wav = Data(capacity: 44 + pcmData.count)
        wav.append(contentsOf: "RIFF".utf8)
        appendLE(riffSize, to: &wav)
        wav.append(contentsOf: "WAVE".utf8)
        wav.append(contentsOf: "fmt ".utf8)
        appendLE(UInt32(16), to: &wav)
        appendLE(UInt16(1), to: &wav) // PCM format
        appendLE(ch, to: &wav)
        appendLE(sr, to: &wav)
        appendLE(byteRate, to: &wav)
        appendLE(blockAlign, to: &wav)
        appendLE(bitsPerSample, to: &wav)
        wav.append(contentsOf: "data".utf8)
        appendLE(dataSize, to: &wav)
        wav.append(pcmData)
        return wav
    }

    private static func appendLE<T: FixedWidthInteger>(_ value: T, to data: inout Data) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }
}
