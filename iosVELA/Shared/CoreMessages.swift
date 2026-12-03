import Foundation

/// Translates text produced by VELA's Rust core (errors from the FFI bridge,
/// import labels) with the shared catalogue `core-messages.json`, bundled from
/// `i18n/catalogue/` at the repo root. The core keeps producing English.
///
/// A catalogue key is the Rust format string, e.g. "Sync failed: {e}". Its
/// placeholders match any text, and the matched values are translated too,
/// since they are often another core message.
enum CoreMessages {
    private struct Template {
        let pattern: NSRegularExpression
        let tokens: [String]
        let french: String
        let literalLength: Int
    }

    private struct Catalogue {
        var exact: [String: String] = [:]
        var templates: [Template] = []
    }

    private static let maxDepth = 3
    private static let placeholder = try! NSRegularExpression(pattern: "\\{[^{}]*\\}")

    private static let catalogue: Catalogue = {
        var result = Catalogue()
        guard let url = Bundle.main.url(forResource: "core-messages", withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let french = object["fr"] as? [String: String] else { return result }
        for (english, value) in french {
            let tokens = matches(in: english)
            if tokens.isEmpty {
                result.exact[english] = value
                continue
            }
            let literals = split(english)
            let source = literals.map(NSRegularExpression.escapedPattern(for:)).joined(separator: "([\\s\\S]+?)")
            guard let pattern = try? NSRegularExpression(pattern: "^\(source)$") else { continue }
            result.templates.append(Template(pattern: pattern, tokens: tokens, french: value,
                                             literalLength: literals.reduce(0) { $0 + $1.count }))
        }
        // Most specific first: "Sync failed: {e}" before "{e}".
        result.templates.sort { $0.literalLength > $1.literalLength }
        return result
    }()

    /// `message` in the app's language; unchanged in English or when unknown.
    static func localize(_ message: String) -> String {
        guard !message.isEmpty, Bundle.main.preferredLocalizations.first?.hasPrefix("fr") == true else {
            return message
        }
        return translate(message, depth: 0)
    }

    private static func translate(_ message: String, depth: Int) -> String {
        if let direct = catalogue.exact[message] { return direct }
        guard depth < maxDepth else { return message }
        let whole = NSRange(message.startIndex..., in: message)
        for template in catalogue.templates {
            guard let match = template.pattern.firstMatch(in: message, range: whole) else { continue }
            let values: [String] = (1..<match.numberOfRanges).map { index in
                guard let range = Range(match.range(at: index), in: message) else { return "" }
                return translate(String(message[range]), depth: depth + 1)
            }
            var named: [String: String] = [:]
            var positional: [String] = []
            for (index, token) in template.tokens.enumerated() where index < values.count {
                if token == "{}" { positional.append(values[index]) }
                else if named[token] == nil { named[token] = values[index] }
            }
            var output = ""
            var next = 0
            let literals = split(template.french)
            let tokens = matches(in: template.french)
            for (index, literal) in literals.enumerated() {
                output += literal
                guard index < tokens.count else { continue }
                let token = tokens[index]
                if token == "{}" {
                    output += next < positional.count ? positional[next] : token
                    next += 1
                } else {
                    output += named[token] ?? token
                }
            }
            return output
        }
        return message
    }

    private static func matches(in text: String) -> [String] {
        placeholder.matches(in: text, range: NSRange(text.startIndex..., in: text)).compactMap { result in
            Range(result.range, in: text).map { range in String(text[range]) }
        }
    }

    /// The text around the placeholders; always one more than `matches`.
    private static func split(_ text: String) -> [String] {
        var parts: [String] = []
        var cursor = text.startIndex
        for result in placeholder.matches(in: text, range: NSRange(text.startIndex..., in: text)) {
            guard let range = Range(result.range, in: text) else { continue }
            parts.append(String(text[cursor..<range.lowerBound]))
            cursor = range.upperBound
        }
        parts.append(String(text[cursor...]))
        return parts
    }
}
