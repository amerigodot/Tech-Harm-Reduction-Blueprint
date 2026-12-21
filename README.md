# Harm Reduction Blueprint:

This workspace operates under a **Harm Reduction Blueprint**. It rejects the illusion of absolute technological purity or total abstinence from digital networks. Instead, it adopts the materialist and compassionate paradigms of **Harm Reduction**—traditionally used in drug safety—translating them into digital operational security, development habits, and technopolitical self-defense.

We recognize that digital platforms, dependency repositories, and economic networks are extractive and addictive by design. Rather than demanding impossible purism, we build infrastructure to mitigate damage, test for toxicity, establish protective barriers, and ensure survival.

---

## 1. The Paradigm Map: From Substance to Code

| Substance Harm Reduction Concept | Digital Translation | Workspace Implementation |
| :--- | :--- | :--- |
| **Reagent / Purity Testing** (Checking for fentanyl, adulterants, toxic cuts) | **Dependency & Telemetry Auditing** (Checking for spyware, tracking, backdoor injection, malicious code) | Automated secret scanners, dependency lockfiles, telemetry blocks, and local network monitors. |
| **Set and Setting** (The internal mental state and physical/social environment) | **Developer Posture & Environment** (Cognitive friction against compulsive execution, distraction-free IDE) | Clean layouts, deliberate manual execution steps, separation of development environments from market noise. |
| **Clean Supplies & Needle Exchange** (Preventing infection/disease transmission through sterile tools) | **Sandbox Separation & Containment** (Ephemeral environments, containerization, segregated identities) | Isolated VMs/containers, dedicated browser profiles, distinct credentials for different security tiers. |
| **Dosage Control & Session Limits** (Preventing toxic accumulation or overdose) | **Cognitive Friction & Time-Boxing** (Preventing dopamine loops, trading hyper-fixation, infinite scrolls) | Hard limits on API usages, structured breaks, scheduled commits, and manual approvals for state transitions. |
| **Overdose Prevention / Naloxone (Narcan)** (Emergency intervention to reverse life-threatening toxicity) | **Revocation & Panic Circuit-Breakers** (Instant-revoke keys, emergency wipe scripts, off-chain halts) | Secret revocation checklists, panic environment variable clearers, air-gapped backup protocols. |

---

## 2. Operational Frameworks

### 🧪 Purity Testing (Dependency & Secret Vetting)
Just as a substance must be tested with chemical reagents to ensure it is not cut with lethal agents, our codebase must be continuously audited for toxic integrations:
- **Zero-Telemetry Policy**: Block IDE and runtime trackers. Development must occur offline-first.
- **Dependency Vetting**: Never install packages blindly. Review lockfiles and avoid dynamic web-based script inclusion.
- **Secret Shielding**: Active automated testing (e.g., `scripts/secrets_shield.py`) to prevent accidental leaks of credentials ("sacred signs") to public logs.

### 🧘 Set and Setting (Cognitive & Spatial Ecology)
"Set" is your cognitive alignment; "Setting" is the digital landscape you occupy.
- **Set**: Do not code under panic or urgent market pressure. High-urgency modes are exploited by attackers to induce poor validation choices (phishing, misconfigured signatures).
- **Setting**: Keep the visual interface clear of gamified metrics (likes, points, price tickers, continuous logs). Introduce *ritual friction* before critical operations (e.g., smart contract deployments or key generations) to force a step back.

### 💉 Clean Supplies (Identity & Environment Isolation)
Never share environments. Cross-contamination of data-shadows is the primary vector for system compromise:
- **Sacred Zones**: API keys, private keys, and seed phrases must never enter standard text layers. They require physical storage or air-gapped handling.
- **Segregated Browsing**: Use separate, hardened browser profiles for testing protocols versus managing personal identity.

### ⏱️ Dosage Control (Dampening Dopamine Loops)
Dopamine loops reduce the human developer to a "data object" acting on automated impulses:
- **Friction by Design**: Require multi-step manual confirmation for execution. Refuse automated tools that make irreversible changes to git or remote configurations.
- **Anacoresis (Retreat)**: Schedule regular periods of total network disconnect. Let the code settle offline.

### 🚨 Naloxone Protocol (Emergency Rollover)
Prepare for the worst-case scenario. If a key is leaked or an environment is compromised:
- **Panic Scripting**: Maintain a quick checklist to rotate API access, invalidate tokens, and scrub Git history.
- **State Salvage**: Define the "acceptable loss" (Reddizione) beforehand. Know what assets are sacrificial and which must be defended at all costs.

---

## 3. Active Workspace Agreements
1. **Never commit raw credentials** to Git. Always use the `.env.example` template.
2. **Run purity tests** (`scripts/secrets_shield.py`) before staging any change.
3. **Enforce clean boundaries** between development layers and execution environments.
4. **Treat data deletion as a form of care**, purging logs and caches regularly.

---

## 4. Licensing (Code & Doctrine)
- **Software & Security Scripts (`scripts/`):** Licensed under the [MIT License](./LICENSE).
- **Theoretical Framework & Paradigm Prose (`README.md`):** Licensed under [Creative Commons Attribution-ShareAlike 4.0 International (`CC BY-SA 4.0`)](./NOTICE).
