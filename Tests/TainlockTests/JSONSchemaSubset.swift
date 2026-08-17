// SPDX-License-Identifier: Apache-2.0
//
//  JSONSchemaSubset.swift
//  TainlockTests — test support (not a product; never a security decision)
//
//  A minimal JSON Schema (draft 2020-12) validator covering EXACTLY the
//  keywords `Conformance/vectors-v1.schema.json` uses, so the test suite can
//  literally validate the committed vectors against the committed schema
//  with no third-party dependency.
//
//  The load-bearing rule: any keyword this validator does not implement is a
//  thrown `unsupportedKeyword`, never a skip. A validator that ignored an
//  unknown keyword would pass documents a real validator rejects — the exact
//  fail-open shape this repository refuses everywhere else. The negative
//  self-tests in ConformanceSchemaTests watch both directions fire.
//
//  Honest limit: this is a SUBSET validator for one authored schema, not a
//  general JSON Schema engine. Other implementations should validate with a
//  standard off-the-shelf validator (CONFORMANCE.md says so); agreement of
//  this subset with the standard semantics is asserted only for the keywords
//  listed in `supportedKeywords`.
//

import Foundation

enum JSONSchemaSubsetError: Error, CustomStringConvertible {
    /// The schema uses a keyword this subset does not implement — refusing is
    /// what keeps "validated" honest.
    case unsupportedKeyword(String, at: String)
    /// The schema itself is malformed (a `$ref` that resolves nowhere, a
    /// non-boolean `additionalProperties`, an invalid `pattern`, …).
    case invalidSchema(String)
    /// The instance failed validation.
    case validationFailed(String)

    var description: String {
        switch self {
        case .unsupportedKeyword(let keyword, let path):
            return "schema keyword '\(keyword)' at \(path) is not implemented by this "
                + "subset validator (refused, not skipped)"
        case .invalidSchema(let reason):
            return "invalid schema: \(reason)"
        case .validationFailed(let reason):
            return "validation failed: \(reason)"
        }
    }
}

/// Validates instances against the closed keyword subset the conformance
/// schema uses. Construction walks the whole schema first and refuses any
/// keyword outside the subset, so an unimplemented constraint can never be
/// silently skipped at validation time.
struct JSONSchemaSubsetValidator {

    /// Assertion keywords this subset implements, plus the inert annotation
    /// keywords it recognizes (`$schema`, `$id`, `title`, `description`,
    /// `$defs` — structure and metadata, not constraints on the instance).
    static let supportedKeywords: Set<String> = [
        "$schema", "$id", "title", "description", "$defs",
        "$ref", "type", "enum", "const", "required", "properties",
        "additionalProperties", "items", "minItems", "maxItems",
        "minLength", "maxLength", "minimum", "pattern", "oneOf",
    ]

    private let root: [String: Any]

    init(schemaData: Data) throws {
        guard let object = try? JSONSerialization.jsonObject(with: schemaData),
              let schema = object as? [String: Any] else {
            throw JSONSchemaSubsetError.invalidSchema("schema is not a JSON object")
        }
        self.root = schema
        try Self.sweepForUnsupportedKeywords(schema, path: "#")
    }

    /// Refuse unknown keywords ANYWHERE in the schema tree, before any
    /// instance is examined. `properties`/`$defs` values and `items`/`oneOf`
    /// members are subschemas; their KEYS at the property-map level are
    /// names, not keywords.
    private static func sweepForUnsupportedKeywords(_ schema: [String: Any], path: String) throws {
        for (key, value) in schema.sorted(by: { $0.key < $1.key }) {
            guard supportedKeywords.contains(key) else {
                throw JSONSchemaSubsetError.unsupportedKeyword(key, at: path)
            }
            switch key {
            case "properties", "$defs":
                guard let map = value as? [String: Any] else {
                    throw JSONSchemaSubsetError.invalidSchema("\(path)/\(key) is not an object")
                }
                for (name, subschema) in map.sorted(by: { $0.key < $1.key }) {
                    guard let sub = subschema as? [String: Any] else {
                        throw JSONSchemaSubsetError.invalidSchema(
                            "\(path)/\(key)/\(name) is not a schema object")
                    }
                    try sweepForUnsupportedKeywords(sub, path: "\(path)/\(key)/\(name)")
                }
            case "items":
                guard let sub = value as? [String: Any] else {
                    throw JSONSchemaSubsetError.invalidSchema(
                        "\(path)/items must be a single schema object in this subset")
                }
                try sweepForUnsupportedKeywords(sub, path: "\(path)/items")
            case "oneOf":
                guard let subs = value as? [[String: Any]] else {
                    throw JSONSchemaSubsetError.invalidSchema("\(path)/oneOf is not an array of schemas")
                }
                for (index, sub) in subs.enumerated() {
                    try sweepForUnsupportedKeywords(sub, path: "\(path)/oneOf/\(index)")
                }
            case "additionalProperties":
                guard value is Bool else {
                    // A schema-valued additionalProperties is legal JSON Schema
                    // but outside this subset — refuse rather than approximate.
                    throw JSONSchemaSubsetError.unsupportedKeyword(
                        "additionalProperties (schema-valued)", at: path)
                }
            default:
                break
            }
        }
    }

    // MARK: Validation

    /// Validate an instance. Throws `.validationFailed` naming the first
    /// violation (deterministic: object keys are visited sorted).
    func validate(instanceData: Data) throws {
        let instance: Any
        do {
            instance = try JSONSerialization.jsonObject(with: instanceData, options: [.fragmentsAllowed])
        } catch {
            throw JSONSchemaSubsetError.validationFailed("instance is not JSON")
        }
        try validate(instance, against: root, path: "$")
    }

    private func resolve(_ ref: String) throws -> [String: Any] {
        // Local $defs pointers only — exactly what the conformance schema uses.
        let prefix = "#/$defs/"
        guard ref.hasPrefix(prefix) else {
            throw JSONSchemaSubsetError.invalidSchema("unsupported $ref '\(ref)' (only #/$defs/*)")
        }
        let name = String(ref.dropFirst(prefix.count))
        guard let defs = root["$defs"] as? [String: Any],
              let schema = defs[name] as? [String: Any] else {
            throw JSONSchemaSubsetError.invalidSchema("$ref '\(ref)' resolves to nothing")
        }
        return schema
    }

    private func validate(_ instance: Any, against schema: [String: Any], path: String) throws {
        if let ref = schema["$ref"] as? String {
            // Draft 2020-12 allows $ref alongside sibling keywords; the
            // conformance schema never mixes them, and the constructor sweep
            // has already vetted the referenced schema's keywords.
            try validate(instance, against: resolve(ref), path: path)
            if schema.count > 1 {
                var siblings = schema
                siblings.removeValue(forKey: "$ref")
                try validate(instance, against: siblings, path: path)
            }
            return
        }

        if let type = schema["type"] {
            guard let name = type as? String else {
                throw JSONSchemaSubsetError.invalidSchema("type must be a single string")
            }
            try checkType(instance, is: name, path: path)
        }
        if let constValue = schema["const"] {
            guard jsonEqual(instance, constValue) else {
                throw JSONSchemaSubsetError.validationFailed("\(path) does not equal the const value")
            }
        }
        if let allowed = schema["enum"] {
            guard let values = allowed as? [Any] else {
                throw JSONSchemaSubsetError.invalidSchema("enum must be an array")
            }
            guard values.contains(where: { jsonEqual(instance, $0) }) else {
                throw JSONSchemaSubsetError.validationFailed("\(path) is not one of the enum values")
            }
        }

        if let s = instance as? String {
            if let min = schema["minLength"] as? Int, s.unicodeScalars.count < min {
                throw JSONSchemaSubsetError.validationFailed("\(path) is shorter than minLength \(min)")
            }
            if let max = schema["maxLength"] as? Int, s.unicodeScalars.count > max {
                throw JSONSchemaSubsetError.validationFailed("\(path) exceeds maxLength \(max)")
            }
            if let pattern = schema["pattern"] as? String {
                try checkPattern(s, pattern: pattern, path: path)
            }
        }

        if let number = instance as? NSNumber, !isBooleanNumber(number) {
            if let minimum = schema["minimum"] as? NSNumber, !isBooleanNumber(minimum),
               number.doubleValue < minimum.doubleValue {
                throw JSONSchemaSubsetError.validationFailed("\(path) is below minimum \(minimum)")
            }
        }

        if let array = instance as? [Any] {
            if let min = schema["minItems"] as? Int, array.count < min {
                throw JSONSchemaSubsetError.validationFailed("\(path) has fewer than \(min) items")
            }
            if let max = schema["maxItems"] as? Int, array.count > max {
                throw JSONSchemaSubsetError.validationFailed("\(path) has more than \(max) items")
            }
            if let items = schema["items"] as? [String: Any] {
                for (index, element) in array.enumerated() {
                    try validate(element, against: items, path: "\(path)[\(index)]")
                }
            }
        }

        if let object = instance as? [String: Any] {
            if let required = schema["required"] as? [Any] {
                for key in required {
                    guard let name = key as? String else {
                        throw JSONSchemaSubsetError.invalidSchema("required entries must be strings")
                    }
                    guard object[name] != nil else {
                        throw JSONSchemaSubsetError.validationFailed(
                            "\(path) is missing required '\(name)'")
                    }
                }
            }
            let properties = schema["properties"] as? [String: Any] ?? [:]
            for (name, subschema) in properties.sorted(by: { $0.key < $1.key }) {
                guard let sub = subschema as? [String: Any] else {
                    throw JSONSchemaSubsetError.invalidSchema("properties/\(name) is not a schema")
                }
                if let value = object[name] {
                    try validate(value, against: sub, path: "\(path).\(name)")
                }
            }
            if let additional = schema["additionalProperties"] as? Bool, additional == false {
                for key in object.keys.sorted() where properties[key] == nil {
                    throw JSONSchemaSubsetError.validationFailed(
                        "\(path) has undeclared property '\(key)'")
                }
            }
        }

        if let alternatives = schema["oneOf"] as? [[String: Any]] {
            var matches = 0
            for alternative in alternatives {
                if (try? validate(instance, against: alternative, path: path)) != nil {
                    matches += 1
                }
            }
            guard matches == 1 else {
                throw JSONSchemaSubsetError.validationFailed(
                    "\(path) matches \(matches) of the oneOf alternatives; exactly 1 required")
            }
        }
    }

    private func checkType(_ instance: Any, is name: String, path: String) throws {
        let ok: Bool
        switch name {
        case "object": ok = instance is [String: Any]
        case "array": ok = instance is [Any]
        case "string": ok = instance is String
        case "boolean":
            ok = (instance as? NSNumber).map(isBooleanNumber) ?? false
        case "integer":
            if let number = instance as? NSNumber, !isBooleanNumber(number) {
                ok = Int(exactly: number) != nil
            } else {
                ok = false
            }
        case "number":
            ok = (instance as? NSNumber).map { !isBooleanNumber($0) } ?? false
        default:
            throw JSONSchemaSubsetError.invalidSchema("unsupported type name '\(name)'")
        }
        guard ok else {
            throw JSONSchemaSubsetError.validationFailed("\(path) is not of type \(name)")
        }
    }

    private func checkPattern(_ value: String, pattern: String, path: String) throws {
        let regex: NSRegularExpression
        do {
            regex = try NSRegularExpression(pattern: pattern)
        } catch {
            throw JSONSchemaSubsetError.invalidSchema("invalid pattern '\(pattern)'")
        }
        let range = NSRange(value.startIndex..., in: value)
        guard regex.firstMatch(in: value, range: range) != nil else {
            throw JSONSchemaSubsetError.validationFailed("\(path) does not match pattern")
        }
    }

    /// JSON-value equality for `enum`/`const`: strings, numbers, booleans,
    /// null — with the boolean/number distinction JSON makes and NSNumber
    /// bridging blurs.
    private func jsonEqual(_ a: Any, _ b: Any) -> Bool {
        switch (a, b) {
        case (let a as String, let b as String):
            return a == b
        case (let a as NSNumber, let b as NSNumber):
            guard isBooleanNumber(a) == isBooleanNumber(b) else { return false }
            return a == b
        case (is NSNull, is NSNull):
            return true
        default:
            return false
        }
    }

    private func isBooleanNumber(_ number: NSNumber) -> Bool {
        CFGetTypeID(number) == CFBooleanGetTypeID()
    }
}
