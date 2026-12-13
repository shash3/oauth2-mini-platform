# AI usage log

How AI assistants were used to build this project: the prompts, what was generated,
and what was reviewed or changed by hand.

## Step 0 – Project setup

**Tool:** Claude Code

**Prompts (summary):**
- Shared the challenge brief and asked for a step-by-step implementation plan in Java / Spring Boot.
- Asked whether to use Java 8 (used at my current job) or a newer version.
- Asked which libraries to use for safe token generation and how to avoid common attacks and data leaks.
- Asked to scaffold the project.

**Decisions:**
- Java 21 + Spring Boot 4.1 instead of Java 8: Java 8 would force Spring Boot 2.7, which is out of open-source support.
- Hand-written token endpoint on top of Spring Security's `JwtEncoder` instead of the full Spring Authorization Server, to keep the scope to what the brief asks for and keep every line explainable.
- RS256 (asymmetric): the resource server only ever holds public keys.
- Key rotation via a JWK Set with `kid`s; the resource server refetches the set when it sees an unknown `kid`.

**Reviewed / changed by hand:**
- _To fill in._
