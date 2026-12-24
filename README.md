# API Request Signer & Replay Guard

A Java 21 multi-module Maven project for HMAC-based request authentication and replay protection.

## Modules

- `signer-core` — framework-independent request canonicalization, HMAC signing, and signature verification.
- `replay-guard` — timestamp validation and replay protection backed initially by an in-memory nonce store.

## Requirements

- JDK 21
- Maven 3.9+

## Build both modules

Run from the directory containing the root `pom.xml`:

```bash
mvn clean verify
```

## Open in IntelliJ IDEA

1. Extract this ZIP.
2. Open the extracted `api-request-signer` folder in IntelliJ IDEA.
3. Select the root `pom.xml` if IntelliJ asks how to import the project.
4. Set the project SDK to JDK 21 and allow Maven to load the modules.

This is one Maven parent project containing exactly two modules. It does not include a Spring Boot demo module.
