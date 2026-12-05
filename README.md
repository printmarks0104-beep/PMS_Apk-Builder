# PMS APK Builder

## Automatic project detection and native build adapters

Keep **Project type = auto**. PMS detects Flutter, Capacitor, Gradle (root or Android subfolder), and the SING'OKEY custom Windows Java/NDK layout. For this custom native project, the repository's trusted `Build-Windows-QA.ps1 -Release` route is used: PMS supplies the persistent production PKCS12 signing identity through child-process environment variables, verifies the existing signed APK, and copies it without re-signing. It never selects `Build-debug.ps1` as a release command and never converts native assets into an incomplete Gradle project.

The native SING'OKEY release route requires Windows PowerShell, JDK, Python, SDK Platform/Build Tools **35.0.0**, NDK **28.2.13676358** and CMake **3.22.1** (in addition to the SDK Build Tools the PMS UI initially detects). The repository's own script detects and, with normal SDK license review, installs missing supported Android packages. A first public release can create a dedicated reusable release certificate only with explicit first-release approval; **an app previously distributed with a production certificate must reuse its original keystore**. If the repository cannot be recognized, PMS refuses the build instead of inventing a migration or producing a broken APK.

The explicit CLI project type is `--type singokey-native`; the recommended GUI setting is `auto`. No project source conversion is required. Adding other custom-native projects should be done through vetted adapters or declarative recipes with a verified signed output, rather than treating their native source as a Gradle wrapper project.

## Production release signing (not debug keys)

PMS generates a dedicated **RSA-3072, SHA256withRSA PKCS#12 release signing key** through JDK `keytool` only when **Allow NEW signing key** is explicitly approved for a truly new application. The generated alias is `pmsrelease`; it is **not** the Android Studio `androiddebugkey` or `debug.keystore`. The key is protected in the Windows DPAPI signing vault and automatically reused for subsequent builds with the same package ID.

The release signing path refuses to import or reuse certificates whose subject identifies them as **CN=Android Debug**, and verifies the signed output certificate fingerprint and package ID. For an app already published or installed, import its **original release keystore** rather than generating a new identity. Google Play App Signing apps must retain the correct **upload key** and follow Play's managed app-signing rules; a fresh unrelated key cannot be used to update an installed app signed by another certificate.

Signing requirements differ by app project. A repository with custom Gradle/Flutter signing setup should supply a trusted PMS build recipe; the verified signer environment is now forwarded to Flutter release builds as well as Gradle. APK generation still requires a local Android SDK/JDK and a successful source build. Tests and source changes alone do not prove that a production APK was built.


**Portable Android APK builder for supported GitHub repositories.** It contains no project keys, private content, payment overrides, hard-coded repository, or approved branch list. You select the repository and branch at run time. All builds take place in a temporary isolated checkout and the GitHub source remains untouched.

## Get the portable Windows EXE

Open [Actions → Build portable Windows EXE](https://github.com/printmarks0104-beep/PMS_Apk-Builder/actions/workflows/portable-exe.yml), run the workflow or choose the most recent successful run, then download `PMS-Apk-Builder-Windows-Portable`. Extract it and open **`PMS-Apk-Builder.exe`**. **No Python installation is needed** on the destination PC. The EXE does not write to Program Files or require an installer.

**External toolchains are still required**: Git, JDK with `keytool`, Android SDK Build Tools (`aapt.exe`, `zipalign.exe`, `apksigner.bat` on Windows), and one framework toolchain (Flutter, Node/npm with Capacitor, or the repository's Gradle wrapper). Those tools are not bundled inside the portable EXE. Flutter/Capacitor/Gradle projects can require additional Android SDK platform/build packages, licenses or local Java configuration. A standalone EXE cannot make an unsupported repository into an Android app.

## What it supports

| Source repository | Build route | Requirements |
|---|---|---|
| Flutter app with `pubspec.yaml`, `android/` | `flutter pub get`, `flutter build apk --release` | Flutter SDK, JDK, Android SDK |
| Capacitor app with lockfile/config | `npm ci`, `npm run build`, `npx --no-install cap sync android`, Gradle | Node/npm, Capacitor project dependencies, Android SDK/JDK |
| Gradle Android application | repository `gradlew[.bat] assembleRelease` | JDK, Android SDK |

The builder signs the **final APK** using the same saved PKCS12 identity for that Android application ID. It checks zip alignment, Android package ID, signer certificate SHA-256, apksigner verification and final file SHA-256, then saves a provenance JSON manifest. It refuses to guess when a project builds multiple APKs or variants. Version codes/names, SDK compatibility, flavor, permissions and release behavior are controlled by the selected repository; adjust and test them there. An APK build does **not** imply the application works on a device.


## Fix for “Android SDK Build Tools missing” on Windows

**v0.1.1 and later correct a Windows-specific detection bug.** Official Windows Android SDK Build Tools commonly contain `aapt.exe`, `zipalign.exe`, **`apksigner.bat`**, not `apksigner.exe`. Previous versions incorrectly looked only for `.exe` and could report missing SDK tools on a configured Windows PC.

- Click **Audit tools** to see discovery results. PMS checks `ANDROID_SDK_ROOT`, `ANDROID_HOME`, `%LOCALAPPDATA%\Android\Sdk`, and other normal SDK locations, using one complete Build Tools version rather than mixing binaries from different versions.
- Click **Find / Select SDK**, and select a directory such as `C:\Users\Administrator\AppData\Local\Android\Sdk` **not** its `build-tools\35.0.0` child. This persists only your SDK root path, not any key.
- If the necessary tools are genuinely missing, use **Android Studio → Settings → Android SDK → SDK Tools → Android SDK Build-Tools**, or use the official SDK command-line tools `sdkmanager` to install a compatible release and accept Android SDK licenses. PMS never silently installs system tools or changes system SDK paths.
- CLI: `python pms_builder.py audit --sdk "C:\Users\Administrator\AppData\Local\Android\Sdk"` and `python pms_builder.py build --repo https://github.com/owner/repo --branch main --sdk "C:\Users\Administrator\AppData\Local\Android\Sdk" --output "C:\VerifiedAPKs"`.
- A **GitHub branch URL** such as `https://github.com/owner/repo/tree/feature/new-ui` is accepted; a GitHub file URL or link containing a query string is deliberately rejected. GitHub authentication and repo access are still necessary.
- A successful **Get branches** only proves the branch lookup worked. It never declares an APK verified. Only a completed build, signing and certificate verification can do that.

Documentation: [Android SDK Manager](https://developer.android.com/tools/sdkmanager) and [Build apps from the command line](https://developer.android.com/build/building-cmdline).

## Fix for Gradle "SDK location not found" (v0.1.2)

After detecting the Android SDK, PMS now forwards its root as both `ANDROID_HOME` and `ANDROID_SDK_ROOT` to npm/Capacitor/Flutter/Gradle build processes. For Gradle, it also writes `sdk.dir=...` in **`local.properties` inside the temporary clone only**, preserving other local properties. This fixes the case where Build Tools were detected but Gradle could not discover the SDK. Your original repository and source checkout are never changed. Other project-specific build dependencies, SDK licenses or signing errors can still stop a build.

## Find an existing signing key on this PC (v0.1.2)

- Click **Find signing keys**. Choose **YES** to scan typical directories for your current Windows account (`Documents`, `Downloads`, `Desktop`, `.android`, Printmarks app-private folders and OneDrive), or **NO** to select another folder or drive. The scan is read-only, bounded, and does not traverse junctions/symlinks, system folders, Git directories or build caches.
- Results show only candidate files ending in `.jks`, `.keystore`, `.p12`, `.pfx` or `.pkcs12`, with their locations and sizes. **A filename match is not proof the certificate belongs to your app.** You must select the ORIGINAL keystore for the application being updated.
- Enter the Android package ID, select the key, and supply its alias and password. A JKS may have a different private-key password; PMS prompts separately. Only on **explicit approval** will PMS read/convert/import that key into the local encrypted signing vault. The original file remains unchanged. The imported certificate is verified; saved identities cannot be overwritten or replaced by another signer automatically.
- Existing released APKs must be updated with their **original** certificate. Do not use **Allow NEW signing key** for an installed app. The local saved vault is protected by Windows DPAPI and should be transferred with a separately encrypted `.pmskey` backup.
- Search does **not** crawl every Windows user account or every connected drive by default; select a custom folder/drive when required. It never searches for or reveals signing passwords and never uploads candidate files to GitHub.

CLI equivalent: `python pms_builder.py find-keys` or `python pms_builder.py find-keys --folder "D:\MyBackups"`.

## Signing keys: important

- On an application's **first ever release only**, choose `Allow NEW signing key` and explicitly approve the warning. This generates an RSA-3072 PKCS12 signing identity with `keytool`. It is stored under `%LOCALAPPDATA%\PMS-Apk-Builder\signing\<application-id>\`.
- For **existing published apps**, turn OFF new-key creation and import the **original JKS or PKCS12 key** and alias first. A new signing identity **cannot update an already-installed app signed with a different key**. PMS can convert a user-selected JKS to its protected PKCS12 vault after verifying the password; the original JKS file is never overwritten.
- The keystore password is randomly generated and encrypted using **Windows DPAPI** for the current Windows user. No plaintext key/password is stored in GitHub, this EXE folder, source checkout, or build logs.
- For another PC, use `Backup key` with a strong passphrase and store the `.pmskey` file **offline** in a secure backup location. It encrypts both the key and password using AES-256-GCM and scrypt. Use `Restore key` on the new PC. **Store the passphrase separately**; there is no recovery if both passphrase and key are lost.
- The vault intentionally refuses to overwrite any existing identity. One package ID maps to one pinned certificate. An app may use different certificates for independent release variants only if they have separate package IDs.
- GitHub **Actions Secrets** are an **optional, explicit opt-in** convenience for CI, not recoverable storage. They can be used by repository workflows and admins with sufficient access can change those workflows. They are *not* a safe replacement for your offline encrypted backup. Never commit private keys in a GitHub folder or file, **even if the repo is private**.

## Reusable build environment secrets

Use **Save build secret** to store a build-only environment variable (for example `API_PUBLIC_TOKEN`) for the selected GitHub repository. It is encrypted locally with Windows DPAPI, supplied only to that repository's build subprocesses and not committed into source. Only enter secrets for repositories **you trust**, because npm/Gradle/Flutter scripts can read and potentially exfiltrate environment variables. Console output attempts to redact exact secret values; no logger can guarantee detection of deliberately transformed/exfiltrated secrets.

Use **Backup build secrets** to create a separately encrypted `.pmsenv` file for transfer. The repository name and passphrase are required to restore it using `restore-secrets`; restores never replace existing saved secrets. GitHub Actions upload is a separate explicit opt-in for a selected repository, and GitHub secrets cannot be downloaded back. Never publish these files or commit them to Git.

## User workflow

1. Launch `PMS-Apk-Builder.exe`. Enter your `https://github.com/owner/repo` **or** a GitHub browser link ending in `/tree/your/branch`; then **Get branches** and select the intended branch. The picker recognizes links with a branch name.
2. Use **Audit tools** to see missing dependencies. If the SDK is installed at a nonstandard location, click **Find / Select SDK** and choose the **SDK root** directory (the folder that contains `build-tools`). This non-secret folder preference is saved for the current Windows user. Set output folder and leave project type as **auto** unless needed.
3. If updating an existing app, click **Find signing keys**, inspect the candidates, and **Import key** with its alias/password first; otherwise authorize automatic creation for a truly new app.
4. **BUILD AND VERIFY APK**. An APK is declared successful only if build, signing, certificate and package validation all pass.
5. Immediately export an **encrypted signing backup**, store it off-PC, and confirm you can restore it on a separate test PC before publishing your app.

Nothing is uploaded to GitHub by a local build. The repository can be public or private, provided your Windows Git authentication permits clone. **Do not build untrusted repositories**: Gradle, npm and Flutter build scripts execute third-party code on your PC.

## Optional GitHub Actions Secrets

The **GitHub secrets** button or `github-secrets` CLI action requires an explicit warning confirmation. It uses an authenticated `gh` CLI and uploads through STDIN, never command-line arguments. It writes `PMS_SIGNING_P12_BASE64`, `PMS_SIGNING_PASSWORD`, `PMS_SIGNING_ALIAS`, `PMS_SIGNING_PACKAGE`, and `PMS_SIGNING_CERT_SHA256` to the **selected application repository's Actions secrets**, not PMS APK Builder itself. Only configure this in a repository whose maintainers/workflows you trust. Avoid exposing Actions secrets to forked pull requests or untrusted build scripts. GitHub won't reveal the secret values back to you. With explicit approval it can also upload the encrypted local project environment-secret values as GitHub Actions secrets. This tool does not automatically add a signing workflow to the application repo.

## Signing preflight and certificate comparison (v0.1.3)

When the selected project contains an unambiguous literal Android application ID,
PMS checks the **existing local signing vault before `npm ci`, Flutter, or Gradle**.
This prevents waiting through a successful compile only to discover that the
original signing key is missing. Dynamic application IDs and product flavors
may not be resolvable statically; in that case PMS checks the actual compiled
APK ID before signing, as before.

**Existing installed apps:** enter the expected Android package ID in the GUI
before building; this must match the selected variant. Click **Find signing keys**,
choose a candidate, and **Import key** with its actual alias/password. If you
have the prior signed APK, click **Compare signer vs old APK** and select that
APK. PMS verifies its package and certificate SHA-256 against the saved signer
and refuses a mismatch. Neither an old APK nor a matching filename reveals
or recovers a lost signing private key.

The generic Capacitor/Gradle/Flutter build route does **not** reproduce custom
application-specific release pipelines or enable special Developer/Customer
build profiles on its own. In particular, a `com.example.app` Customer build is
not a `com.example.app.dev` Developer APK. Select the intended repo branch,
app variant, package ID and original signing identity; never publish the wrong
variant, or substitute a newly generated signer for an existing installed app.

CLI examples:

```powershell
python pms_builder.py build --repo https://github.com/owner/app --branch main --package com.example.app
python pms_builder.py verify-old-apk --package com.example.app --apk C:\Backups\OldSigned.apk
```

## CLI / local development

```powershell
python -m pip install -r requirements.txt
python pms_builder.py                         # GUI
python pms_builder.py audit
python pms_builder.py branches --repo https://github.com/owner/project
python pms_builder.py build --repo https://github.com/owner/project --branch feature/my-branch --output C:\\APK-output
python pms_builder.py keys
python pms_builder.py secrets --repo https://github.com/owner/project
python pms_builder.py set-secret --repo https://github.com/owner/project --name API_PUBLIC_TOKEN
python pms_builder.py backup-secrets --repo https://github.com/owner/project --output C:\Backups\project.pmsenv
python pms_builder.py restore-secrets --repo https://github.com/owner/project --file C:\Backups\project.pmsenv
python pms_builder.py backup --package com.example.app --output C:\\Backups\\app.pmskey
python pms_builder.py restore --file C:\\Backups\\app.pmskey
python pms_builder.py import-key --package com.example.app --keystore C:\\secure\\original.p12 --alias release
python pms_builder.py github-secrets --repo https://github.com/owner/project --package com.example.app --confirm-upload --include-build-secrets
python -m unittest discover -s tests -v
```

To build the EXE locally (on Windows): `python -m pip install -r requirements-build.txt` then `pyinstaller --noconfirm --clean --onefile --windowed --name PMS-Apk-Builder --hidden-import tkinter.simpledialog pms_builder.py`. GitHub Actions packages the same files as a portable ZIP automatically.

## Limits and safety

- Only **Windows 10/11** for the EXE's local signing vault (Windows DPAPI). The source can run tests on Linux, but local signing storage requires Windows.
- **GitHub HTTPS URLs** only for project selection; any GitHub branch is supported if it contains a recognized Android app. No hard-coded brand or branch exceptions. The selected repo must permit authorized access.
- Toolchains must be installed; this release does not auto-download SDK binaries, Java, Flutter, or Node, or request elevation.
- App-specific build profiles/variants, multi-module selection, Google Play App Signing upload-key rules, managed signing, multiple APK splits and AAB releases require explicit per-project support and are **not** silently bypassed.
- This project does not move application private assets or secrets from the uploaded legacy builder into the new repository. Do not put passwords, songbook keys, or API tokens in app source or this repository.
- Always test installed APKs on an actual Android device, and verify the target app’s licensing, premium flags and payments independently; this tool does not grant or bypass entitlements.

## v0.1.4 — Correct native builds via repository-owned recipes

**Important change from v0.1.3:** A generic `npm ci` → Capacitor sync → Gradle build is *not* an equivalent replacement for a project's own release pipeline. Projects that ship custom Android native code must use their own checked-in `.pms-apk.json`. PMS refuses the generic route when it detects the standard `native/` plus `scripts/prepare-android.mjs` layout without a recipe, instead of producing a misleadingly small "verified" APK. Other repositories with different custom-native layouts should also add a recipe rather than relying on the generic route.

The EXE still builds arbitrary **supported Android repositories and branches** without a hard-coded owner, app, or branch. Each repository owns its unique build behavior. A recipe is executable project policy; **only build trusted repos/branches** because build scripts can access repository build secrets. PMS never uploads these secrets except through the existing separate explicit Actions-secrets approval flow.

A schema-1 recipe named `.pms-apk.json` belongs at the project root:

```json
{
  "schema": 1,
  "profiles": {
    "release": {
      "projectType": "capacitor",
      "package": "com.example.app",
      "signerSha256": null,
      "minApkBytes": 100000,
      "environment": { "APP_BUILD_MODE": "release" },
      "requiredEnvironment": ["APP_PUBLIC_CONFIGURATION"],
      "steps": {
        "beforeSync": [["node", "scripts/check-release.mjs"]],
        "afterSync": [["node", "scripts/prepare-android.mjs"]],
        "beforeGradle": [],
        "afterSign": [["node", "scripts/verify-apk.mjs", "{apk}"]]
      }
    }
  }
}
```

For **published applications**, replace `null` with the pinned **original signing certificate's 64-digit lowercase SHA-256**. PMS refuses a saved key with a different certificate **before compilation**, and will not generate another signer when the recipe pins the original. Never use a new signer to replace an old app. Your project's own profile may require additional secrets (entitlement public keys, encrypted content keys), which remain encrypted in the per-repository local vault. Profiles may define distinct Developer/Customer package IDs and preparation/verification stages; selecting the wrong profile or package fails closed.

**Execution order (Capacitor):** clone a selected branch and pin the commit → choose recipe profile and verify original signer → fetch encrypted repository build secrets → `npm ci` → `npm run build` → `beforeSync` hooks → Capacitor add/sync → `afterSync` hooks → `beforeGradle` hooks → Gradle `assembleRelease` → verify package and sign with the saved key → apply minimum APK size and `afterSign` checks → reverify signer, final hash, and write the manifest. No source repository is modified; native preparation runs inside the disposable checkout. Flutter and Gradle projects can use pre-Gradle and post-sign hooks.

**Use:** select an app's recipe profile in the GUI's **Build recipe profile** field (`auto` for one profile) or pass `--recipe-profile release` with CLI `build`. When more than one recipe profile is defined, choose one explicitly. The `.pms-apk.json` does not contain signing keys or passwords. It cannot silently override the toolchain, signing, or GitHub credentials. Supported command executables are `node`, `python`, `npm`, `npx`, `flutter`, `java`, and `keytool`. Command arrays are passed directly, not executed through a shell. Keep required native files and post-sign verification under source control. See `examples/pms-apk.example.json` for a generic starting point.

**Security note:** The selected repository may itself run arbitrary code during npm, Gradle, Flutter, or recipe hooks. Do not supply secrets to untrusted branches. A successful EXE packaging/test run alone does not certify a project's APK on a real Android phone.

For repositories that cannot or should not be changed, you can instead use a **local recipe file**: click **Select recipe file** in the EXE or pass `--recipe-file C:\path\to\trusted-recipe.json`. This applies the selected recipe to the checked-out branch without adding any file or commit to the source repository. The local path is not automatically remembered across apps, so the wrong repository's recipe cannot silently run. Never select recipes from untrusted sources. Profiles and certificate guards work identically for local and repository-owned recipes.

## Automatic signing-key matching (v0.1.5)

Selecting a repository/branch in the EXE triggers a **local, read-only** signing-key
preflight by default. The **Auto-match signer** button runs it again. The app
checks the exact selected branch's `.pms-apk.json` or selected local recipe,
uses the recipe profile's package ID and optional `signerSha256`, and checks the
DPAPI-protected signing vault first. Compatible saved identities are reused
without needing to browse for a key.

If a matching saved identity is unavailable, the app searches likely current-user
folders and nested `Owner-Private`, `Developer-Private`, and other private/builder
folders generically. Use **Add key folder** once for any other location or drive;
only directory paths, not private keys, are saved in the settings file. Search
limits prevent unbounded scanning. It never automatically imports, sends or
copies keystore files during discovery.

For **JKS**, the tool can inspect the *public signing certificate* without a
password and highlight a candidate matching the pinned SHA-256. The JKS file's
integrity cannot be authenticated until its password is supplied: a candidate
is **not verified** until keytool unlocks/imports it, confirms its alias,
private-key access, and exact certificate fingerprint. For encrypted PKCS12,
no match is claimed until the correct password is supplied. A repository with
no pinned certificate cannot be matched reliably by filename, folder or branch
name alone: provide an approved recipe signer SHA-256 or an original signed APK
for comparison.

With approval, an original signer that matches the recipe can be stored *alongside*
a different already saved signer for the same package, under the certificate-
pinned `alternatives` directory in the local encrypted signing vault. The existing
identity is never overwritten, deleted or silently reassigned. Recipe builds
select the **exact** certificate fingerprint for that package. Customer and
Developer signing identities remain isolated. A `.pmskey` encrypted backup
requires its passphrase to restore; GitHub Actions Secrets cannot be retrieved.

**CLI preflight** (no key material or password required):

```powershell
PMS-Apk-Builder.exe match-keys --repo https://github.com/owner/repo --branch main --recipe-profile customer --recipe-file C:\private\customer.pms-apk.json
```

This searches locally and reports candidate paths and public certificate matches;
it does **not** prove an APK is compatible until the complete native release
recipe, private signing-key authentication, and APK verification succeed.

## v0.1.6 — Independent Developer recipes and native artifact checks

PMS remains a **portable, multi-repository** Windows EXE. It does not embed
SING'OKEY keys, application-specific build steps or branch names. The separate
optional SING'OKEY recipe archive is used only when deliberately selected.

Schema-1 recipes now accept three additional optional fields:
- `allowNewSigner` (default `false`): requires explicit first-install
  authorization to create a signing identity, then saves and reuses it. A recipe
  with a pinned `signerSha256` must not allow new signer creation.
- `requiredApkEntries`: exact APK ZIP members that **must** exist and contain
  readable, nonempty data (for example ABI-specific native libraries, a
  protected application bundle and build watermark). These checks run before
  and after post-sign hooks, in addition to any project-defined verifiers.
- `requiredFileEnvironment`: selected file-path variables from
  `requiredEnvironment`; each must reference a normal, nonempty local file
  outside the temporary source checkout.

Native recipe signing values are also passed to **Gradle itself**. A valid
generic Capacitor shell is no longer accepted as a full release if the recipe
requires additional Android native components.

The sample Developer recipe uses a separate app identity and an independent
local Developer Songbook key file. The Customer recipe keeps its pinned
original signing certificate and payment-gating checks. These recipes do
**not** enable Customer Premium bypass, regenerate a published app signer, or
automatically modify an existing SING'OKEY GitHub branch. Existing v3.5
optional 47,997-song original-songpack Developer compatibility is **not**
automatically replicated. A real signed APK and device test remain required.

**Signing-key discovery:** v0.1.5's auto-match signer functionality is retained.
Automatic matching does not grant authorization to rotate a published
certificate; the recipe's pinned SHA-256 still decides release eligibility.


## SaaS-style local workspace (0.1.7)

The dashboard, signing vault, workspace tools and live activity pages use the existing Tk desktop engine. No cloud build service or payment credentials are introduced.

| Native SINGOKEY profile | Package | Behavior |
| --- | --- | --- |
| `singokey-developer` | `com.mjr.singokey.debug` | Requires a separate debug-enabled source build; saved independent signer |
| `singokey-sandbox` | `com.mjr.singokey.sandbox` | Requires source `-Sandbox` support in both PowerShell scripts and a non-debuggable APK with the exact test payment profile |
| `singokey-customer` | `com.mjr.singokey` | Original production signer required; never generates a replacement |

Choose a profile in the dashboard or pass `--recipe-profile singokey-developer` (or another profile) in CLI build/match-keys. These modes are restricted to the native SINGOKEY source. Developer and sandbox builds do not receive the repository's saved build-secret vault. New signing identities require explicit first-install consent and cannot share saved certificates with another variant. The existing generic auto/recipe flow remains available.

**Sandbox is deliberately blocked on branches without the checkout client.** The builder cannot implement billing in the target application. The upstream source must implement the sandbox switch, non-debuggable package, verified test license acceptance, and embed assets/payment-profile.json with mode=test, endpoint=https://lbxowimckjbmqfobjqlw.supabase.co/functions/v1/karaokey-payments, amountMinor=9900, currency=PHP, product=TV_LIFETIME. The builder verifies this contract but does not prove payment functionality. Production and sandbox integration require physical-device QA. Never include merchant keys in an APK.
