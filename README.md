# AI-Driven Hybrid Post-Quantum Secure Communication Framework

An AI-driven web security assessment platform that evaluates the cryptographic and TLS security posture of websites, estimates their readiness for the post-quantum cryptography (PQC) era, and provides explainable migration recommendations.

## 🚀 Project Overview

The rapid development of quantum computing creates a long-term risk for widely used public-key cryptographic algorithms such as RSA and ECC. Organizations therefore need a practical way to understand their current cryptographic exposure and identify suitable post-quantum alternatives.

This project provides a web-based assessment framework that:

1. Analyzes a target website's TLS/SSL configuration and security headers.
2. Extracts relevant cryptographic and certificate information.
3. Evaluates security and quantum-readiness characteristics.
4. Applies machine-learning-based risk analysis.
5. Recommends appropriate post-quantum cryptographic alternatives.
6. Provides explainable recommendations so users can understand why a recommendation was made.
7. Generates an automated PDF security assessment report.

## 🎯 Objectives

- Assess the current cryptographic security posture of web applications.
- Identify cryptographic components that may require future migration.
- Provide an AI-assisted quantum-readiness assessment.
- Recommend post-quantum cryptography (PQC) migration options.
- Improve transparency through explainable AI.
- Generate an easy-to-understand security report for technical and non-technical stakeholders.

## 🏗️ High-Level Architecture

```text
                    ┌─────────────────────┐
                    │     User / Admin    │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │   Web Application   │
                    │   Assessment UI     │
                    └──────────┬──────────┘
                               │
                               ▼
              ┌────────────────────────────────┐
              │     Security Assessment        │
              │                                │
              │ • TLS / SSL Analysis           │
              │ • Certificate Analysis         │
              │ • Security Headers             │
              │ • Crypto Parameters            │
              │ • Vulnerability References     │
              └───────────────┬────────────────┘
                              │
                              ▼
              ┌────────────────────────────────┐
              │       AI / ML Analysis         │
              │                                │
              │ • Risk Classification          │
              │ • Feature Analysis              │
              │ • Explainability               │
              │ • Recommendation Engine        │
              └───────────────┬────────────────┘
                              │
                              ▼
              ┌────────────────────────────────┐
              │      PQC Recommendations       │
              │                                │
              │ • ML-KEM                        │
              │ • ML-DSA                        │
              │ • Migration Guidance            │
              └───────────────┬────────────────┘
                              │
                              ▼
                    ┌─────────────────────┐
                    │ Automated PDF Report │
                    └─────────────────────┘
