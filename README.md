# NextIteration.SpectreConsole.Auth

[![NuGet](https://img.shields.io/nuget/v/NextIteration.SpectreConsole.Auth.svg)](https://www.nuget.org/packages/NextIteration.SpectreConsole.Auth/)
[![Downloads](https://img.shields.io/nuget/dt/NextIteration.SpectreConsole.Auth.svg)](https://www.nuget.org/packages/NextIteration.SpectreConsole.Auth/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![.NET](https://img.shields.io/badge/.NET-8.0%20%7C%2010.0-purple.svg)](https://dotnet.microsoft.com/)
[![CI](https://github.com/StuartMeeks/NextIteration.SpectreConsole.Auth/actions/workflows/ci.yml/badge.svg)](https://github.com/StuartMeeks/NextIteration.SpectreConsole.Auth/actions/workflows/ci.yml)

Encrypted credential storage and ready-made `accounts` commands for CLI tools built on [Spectre.Console](https://spectreconsole.net/).

Stop copy-pasting the same `~/.app/creds.json` + AES boilerplate into every CLI you build. Drop this package in, register your provider, and `my-cli accounts add` / `list` / `select` / `delete` just works — with AES-GCM encryption, atomic writes, hardened filesystem permissions, and a pluggable model for any provider your tool talks to.

> [!WARNING]
> **Any program running as your user can use these credentials — and that includes AI coding agents.**
> This library protects stored credentials from *other users* on the machine and from someone who copies
> the files without your secrets. It cannot protect them from code running under *your own* account:
> malware, a compromised package dependency, or an AI agent you've given a terminal. Such a program can
> decrypt the store directly or simply run your CLI and act with whatever credentials it holds. Don't give
> an agent shell access where credentials it shouldn't use are stored. See
> [Who can read your credentials](#who-can-read-your-credentials).

---

## Features

- **`accounts` command branch** — `add`, `list`, `select`, `delete`, `export`, `import` wired into your existing `CommandApp` with a single call.
- **AES-GCM authenticated encryption** — tamper detection on every read, no padding-oracle surface.
- **Hardened storage** — Unix mode `0600` on credential files, Windows ACL stripped of inheritance so only the current user + SYSTEM can read the credentials directory.
- **Atomic writes** — crash mid-write never leaves a half-written credential or keystore on disk.
- **Provider-aware list rendering** — your `accounts list` output shows provider-specific columns (masked token, base URL, actor, whatever you need) instead of a flat table.
- **Extensible** — bring your own provider by implementing three small interfaces. Adobe, Airtable, and SoftwareOne provider packages ship separately.
- **DPAPI option on Windows** — swap the default cross-platform backend for Windows DPAPI with one factory call.
- **Cancellable throughout** — every `ICredentialManager` member takes a `CancellationToken`, wired down to a `GCancellable` on the libsecret backend so a prompting secret store cannot wedge your CLI.
- **Zero compiler warnings, fully documented public surface** — `<GenerateDocumentationFile>` on, analyzers on, `TreatWarningsAsErrors` on.

---

## Install

```shell
dotnet add package NextIteration.SpectreConsole.Auth
```

Pair it with one or more provider packages (or write your own — see [Extending](#extending-with-a-custom-provider)):

```shell
dotnet add package NextIteration.SpectreConsole.Auth.Providers.Adobe
dotnet add package NextIteration.SpectreConsole.Auth.Providers.Airtable
dotnet add package NextIteration.SpectreConsole.Auth.Providers.SoftwareOne
dotnet add package NextIteration.SpectreConsole.Auth.Providers.GitHub
```

Targets `net8.0` and `net10.0`.

**Pair matching major versions.** Each provider package depends on this one through a
major-capped range, so `2.x` providers require `2.x` of this package and NuGet will refuse to
mix them:

| This package | Provider packages |
|---|---|
| `2.x` | `2.x` |
| `1.x` | `1.0.1`+ |

That refusal is deliberate and worth understanding. `ICredentialManager` changed shape in
2.0.0, and the providers call into it — so a `1.x` provider assembly running against `2.x` of
this package would fail at *runtime* with `MissingMethodException`. The version cap turns that
into a resolution error you read at restore time instead.

---

## Quick start

Inside your `Program.cs` — assuming you already have a DI container and a Spectre.Console.Cli `CommandApp` wired up:

```csharp
using NextIteration.SpectreConsole.Auth;
using NextIteration.SpectreConsole.Auth.Providers.Adobe;

// 1. Register the credential store, pointing at a per-app directory
services.AddCredentialStore(opts =>
{
    opts.CredentialsDirectory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        ".my-cli", "credentials");
});

// 2. Register the provider(s) you care about
services.AddAdobeAuthProvider();

// 3. Hook the `accounts` branch into your command configurator
app.Configure(config =>
{
    config.AddAccountsBranch();
    // ... your other commands
});
```

That's it. Running your CLI now:

```console
$ my-cli accounts add --provider Adobe --name prod
Enter IMS URL [https://ims-na1.adobelogin.com/]:
Enter API Key: ********
Enter Client Secret: ********
Enter Base URL [https://partners.adobe.io/]:
Select environment:
> Production
  Sandbox
Successfully added credential with ID: 8f4e...
Do you want to set this as the active credential for this environment? [y/N]: y
```

And from inside any of your command handlers:

```csharp
public sealed class SyncCommand(AdobeAuthenticationService auth) : AsyncCommand
{
    public override async Task<int> ExecuteAsync(CommandContext context, CancellationToken cancellationToken)
    {
        var token = await auth.AuthenticateAsync(cancellationToken);
        // use token.GetAuthorizationHeader() on outgoing requests
        return 0;
    }
}
```

---

## The `accounts` branch

| Command | Description |
|---|---|
| `accounts add` | Interactive: pick a provider, name the credential, fill in provider-specific fields. |
| `accounts list` | Table of stored credentials, grouped by provider, with provider-specific columns (masked tokens, URLs, etc.). Entries whose payload cannot be read are still listed, marked `(unreadable)`, so you can see and remove them. |
| `accounts select [id]` | Mark one credential as the active one for its provider. Subsequent `AuthenticateAsync()` calls use it. |
| `accounts replace [id]` | Replace a credential's secret in place — a rotated token, a fresh session cookie. Keeps its id, name, environment and selection, so `AuthenticateAsync()` picks up the new value at once. Offered only for providers that register an `ICredentialReplacer` (see below). |
| `accounts delete [id] [--force]` | Remove a credential. Clears the selection if it pointed at the deleted entry. |
| `accounts export <file> [--force]` | Write every credential to a single passphrase-encrypted archive. |
| `accounts import <file> [--on-conflict skip\|overwrite]` | Restore credentials from an archive into this machine's store. |
| `accounts info` | Show where and how credentials are stored: the backend, the credentials directory, keystore and selections paths, the encryption in use (AES-GCM file, DPAPI, Keychain, libsecret or a custom type), whether `AdditionalEntropy` is set, and the directory's permissions. Never decrypts anything or touches an OS secret store. |

Every command accepts `-v` / `--verbose` for full stack-trace output when something goes wrong.

### Moving credentials between machines

How portable your on-disk store is depends on the backend:

- **Default file backend** (no `AdditionalEntropy`): the credentials directory is self-contained and **portable** — copy the whole directory, `.keystore` included, to another machine or user and it still decrypts. Convenient, but it means the files are only as protected as their filesystem permissions (see [Security model](#security-model)).
- **Hardened file backend** (`AdditionalEntropy` set) or the **Keychain / libsecret / DPAPI** backends: the store is bound to a caller secret or the OS secret store, so a raw copy won't decrypt elsewhere.

For a portable transfer that works regardless of backend — and is safer than copying raw files, since it's protected by a passphrase rather than just filesystem permissions — use `accounts export` / `accounts import`, which re-encrypt the whole set under a passphrase you carry:

```console
# On the old machine — you'll be prompted for a passphrase (and to confirm it):
$ my-cli accounts export credentials.bundle
Exported 4 credential(s) to credentials.bundle.

# Copy credentials.bundle to the new machine, then:
$ my-cli accounts import credentials.bundle
```

- **Passphrase-only.** The archive is AES-256-GCM encrypted with a PBKDF2-derived key (600,000 iterations, random per-export salt). There is no plaintext export. For scripting, read the passphrase from an environment variable with `--passphrase-env MY_VAR` instead of being prompted. On Unix the archive file is written `0600`.
- **Conflicts.** An imported credential is matched to an existing one on *(provider, account name, environment)*. On a match you're prompted to skip or overwrite; pass `--on-conflict skip` or `--on-conflict overwrite` to decide up front (a non-interactive run with no flag skips).
- **Fidelity.** Account IDs and which credential is selected are preserved. Original creation timestamps are preserved on the file and libsecret backends; the macOS Keychain assigns its own, so imported items show a fresh timestamp there.
- **A credential that cannot be read is left out, not exported blank.** If the store holds an entry the keystore can no longer decrypt — after the `AdditionalEntropy` value changed, say, or a file corrupted on disk — `accounts export` skips it and tells you how many it skipped. The archive is then genuinely incomplete, which is why it says so: writing an empty payload instead would restore *over* a real secret at the far end. `accounts list` marks the same entries `(unreadable)` so you can see which they are.

> The archive contains **every stored secret**, protected only by your passphrase. Choose a strong one and treat the file as sensitive.

---

## Security model

Credentials are encrypted with **AES-GCM** (authenticated — tampering is detected on decrypt). The data-encryption key is itself encrypted and stored in a `.keystore` file inside your credentials directory. The key-encryption key (KEK) is derived via PBKDF2-HMAC-SHA256 (600,000 iterations) from a random salt stored in the `.keystore` header — with **no machine, user, or OS input**. (Earlier versions folded machine/user/OS identity into the KEK; that broke the store on a machine rename or OS update and was never a real security boundary, so it was removed.)

**What this protects against:**

- Other users on the same machine reading your credentials (filesystem permissions on the credentials directory enforce this).
- Undetected tampering of the keystore or credential files (AES-GCM's authentication tag refuses decryption on any modification — a tampered header salt just yields a wrong key, which the tag then rejects).

**What it does *not* protect against** (in default mode):

- **Anyone who obtains a copy of the credentials directory.** The KEK is derived from the (non-secret, stored) header salt and a fixed constant, so the `.keystore` is self-describing: whoever has the files can derive the KEK and decrypt. In default mode the store is portable *by design*, and the boundary is purely the filesystem permissions. Close this gap by supplying `AdditionalEntropy` (see below) or by using DPAPI / a platform keychain.
- A compromised running process: once your CLI has decrypted a credential in memory, it's in memory.
- **Any code running as your user, including AI agents.** See the next section.

### Who can read your credentials

The protections above are aimed at *other* users and at stolen copies of the files. None of them can tell
you apart from another program running under your own account. If something can run commands as you, it
can read your credentials. It doesn't need to break any encryption: it can decrypt the store the same way
your CLI does, or it can run your CLI and let it do the work.

That makes AI coding agents worth thinking about specifically. An agent that can run shell commands on your
machine (to build, test or "just check something") has the same access to your credentials as you do, and
an agent that is confused or manipulated by text it reads (a malicious README, issue or web page) can use
them. The same goes for any dependency or tool that runs code as you.

How each backend fares against code running as you:

| Backend | Same-user code can read credentials? |
|---|---|
| File (default mode) | **Yes.** The boundary is filesystem permissions, which your own processes pass. |
| File with `AdditionalEntropy` | **Yes**, if that code can also reach the entropy. Usually it can: an environment variable, a file, or a value compiled into your CLI. |
| Windows DPAPI | **Yes.** DPAPI keys are bound to your Windows login, so any process running as you can decrypt. |
| Linux libsecret | **Yes**, while the keyring is unlocked, which is normally the whole time you're logged in. |
| macOS Keychain | **Partly.** macOS can ask before an item is read by an application other than the one that stored it. The check is per application binary, though, and it doesn't stop a program running your CLI itself. |

What actually helps:

- **Keep agents away from credentials they shouldn't use.** Run them in a container, VM, dev container or
  separate OS account that doesn't have your credentials directory or keyring. Don't approve shell access
  on a machine holding production credentials unless you'd hand those credentials to the agent directly.
- **Give credentials as little power as possible.** Use least-privilege, short-lived tokens where the
  provider allows it, so a leaked token is worth less and expires sooner. Each
  [official provider's README](#official-provider-packages) says how for that service. For example,
  from 2.5.0 the GitHub provider saves each refreshed token back to the store, which makes
  expiring tokens practical.
- **Rotate and remove.** Revoke a secret at the provider, then store its replacement. Where the
  provider supports it, `accounts replace` (or `ReplaceCredentialAsync`) swaps the new secret in
  without re-adding the account; otherwise `accounts add` the new one, `accounts select` it and
  `accounts delete` the old one. Do this after anything suspicious has run as you.

**Hardening with `AdditionalEntropy`:**

The default KEK has no secret input, so anyone who copies the `.keystore` file can derive it and decrypt. Pass a secret into `CredentialStoreOptions.AdditionalEntropy` to make the KEK depend on something that is *not* in the file:

```csharp
services.AddCredentialStore(opts =>
{
    opts.CredentialsDirectory = Path.Combine(userProfile, ".my-cli", "credentials");
    opts.AdditionalEntropy = Convert.FromHexString(
        Environment.GetEnvironmentVariable("MY_CLI_ENTROPY_HEX")
        ?? throw new InvalidOperationException("MY_CLI_ENTROPY_HEX not set"));
});
```

The entropy is mixed into the PBKDF2 password so the KEK depends on this value, which is never stored in the keystore. An attacker with the keystore file but without the entropy can't decrypt. Common sources: a per-deployment secret from env / HSM, a value from a secret manager, a user-entered passphrase. If you specifically want machine binding, make the entropy a per-machine secret — that puts the binding on a value you control rather than on a discoverable identifier.

Caveats:

- Changing the entropy value invalidates the existing keystore — decryption will fail with "integrity check" and credentials must be re-added.
- `AdditionalEntropy` is ignored when `UseKeychain` or `UseKeyring` is set (those backends don't use PBKDF2).

The real security boundary is the **filesystem permissions on the credentials directory**. On first creation the library sets:

- **Unix:** mode `0700` on the directory, `0600` on every file.
- **Windows:** ACL inheritance disabled, explicit `FullControl` for the current user and `SYSTEM` only.

### Choosing a backend

The file backend is the default because it works everywhere, including containers, CI and SSH-only
servers. Where the OS has a secret store, prefer it. Credentials then can't be read from a copy of
your files (a backup, a synced home directory, a disk image) without your OS login, and you don't
have to find somewhere safe to keep `AdditionalEntropy`.

| Where your CLI runs | Recommended backend |
|---|---|
| Windows | DPAPI, via `CredentialEncryptionFactory.CreateDpapi()`. See [Switching to DPAPI](#switching-to-dpapi-on-windows). |
| macOS | Keychain (`UseKeychain`). The only backend that can ask before another app reads an item. See [macOS Keychain backend](#macos-keychain-backend-experimental). |
| Linux desktop | libsecret (`UseKeyring`), with GNOME Keyring. See [Linux libsecret backend](#linux-libsecret-backend-experimental). |
| Headless Linux, containers, CI | The file backend with `AdditionalEntropy` from a secret the environment already protects. |

The Keychain and libsecret backends are still marked experimental, and switching backend doesn't
carry stored credentials across. Move them with `accounts export` and `accounts import` (see
[Moving credentials between machines](#moving-credentials-between-machines)). None of these backends
stops code running as you; see [Who can read your credentials](#who-can-read-your-credentials).

---

## Extending with a custom provider

Two interfaces you must implement — `ICredentialCollector` and an
`IAuthenticationService<,>` — plus the credential and token types they work with, and an
optional `ICredentialSummaryProvider` for the `accounts list` columns. One DI registration.

The worked example below builds a GitHub PAT provider because it is the smallest useful one.
Note that it already ships as
[`…Providers.GitHub`](https://www.nuget.org/packages/NextIteration.SpectreConsole.Auth.Providers.GitHub/),
so take this as the pattern rather than as something you need to write:

```csharp
using System.Text.Json;
using NextIteration.SpectreConsole.Auth.Commands;
using NextIteration.SpectreConsole.Auth.Credentials;
using NextIteration.SpectreConsole.Auth.Persistence;
using NextIteration.SpectreConsole.Auth.Services;
using NextIteration.SpectreConsole.Auth.Tokens;
using Spectre.Console;

// 1. The credential — what you persist on disk (encrypted).
public sealed class GitHubCredential : ICredential
{
    public static string ProviderName => "GitHub";
    public static List<string> SupportedEnvironments => ["Production"];
    public required string PersonalAccessToken { get; init; }
    public required string Environment { get; init; }
}

// 2. The token — what AuthenticateAsync returns.
public sealed class GitHubToken : IToken
{
    public required string AccessToken { get; init; }
    public bool IsExpired => false;
    public string GetAuthorizationHeader() => $"Bearer {AccessToken}";
}

// 3. The authentication service — exchanges credential for token.
public sealed class GitHubAuthenticationService(ICredentialManager manager)
    : IAuthenticationService<GitHubCredential, GitHubToken>
{
    public async Task<GitHubToken> AuthenticateAsync(CancellationToken cancellationToken = default)
    {
        var json = await manager.GetSelectedCredentialAsync(GitHubCredential.ProviderName, cancellationToken)
            ?? throw new InvalidOperationException("No GitHub credential selected");
        var credential = JsonSerializer.Deserialize<GitHubCredential>(json)!;
        return await AuthenticateAsync(credential, cancellationToken);
    }

    public Task<GitHubToken> AuthenticateAsync(GitHubCredential credential, CancellationToken cancellationToken = default) =>
        Task.FromResult(new GitHubToken { AccessToken = credential.PersonalAccessToken });

    public Task<bool> ValidateTokenAsync(GitHubToken token, CancellationToken cancellationToken = default) =>
        Task.FromResult(!token.IsExpired);
}

// 4. The collector — prompts the user during `accounts add`.
public sealed class GitHubCredentialCollector : ICredentialCollector
{
    public string ProviderName => GitHubCredential.ProviderName;

    public async Task<(string credentialData, string environment)> CollectAsync(
        CancellationToken cancellationToken = default)
    {
        var pat = await AnsiConsole.PromptAsync(
            new TextPrompt<string>("GitHub personal access token:").Secret(), cancellationToken);
        var credential = new GitHubCredential
        {
            PersonalAccessToken = pat,
            Environment = "Production",
        };
        return (JsonSerializer.Serialize(credential), credential.Environment);
    }
}

// 5. (Optional) The summary provider — columns in `accounts list`.
public sealed class GitHubCredentialSummaryProvider : ICredentialSummaryProvider
{
    public string ProviderName => GitHubCredential.ProviderName;
    public IReadOnlyList<KeyValuePair<string, string>> GetDisplayFields(string decryptedJson)
    {
        var c = JsonSerializer.Deserialize<GitHubCredential>(decryptedJson)!;
        var masked = c.PersonalAccessToken[..4] + "..." + c.PersonalAccessToken[^4..];
        return [new("Token", masked)];
    }
}

// 6. (Optional) The replacer — opts the provider into `accounts replace`.
//    It receives the current payload (null if it can't be read on this machine),
//    so it can prompt for just the part that rotates. The environment never changes.
public sealed class GitHubCredentialReplacer : ICredentialReplacer
{
    public string ProviderName => GitHubCredential.ProviderName;

    public async Task<string> CollectReplacementAsync(
        string? currentCredentialData, CancellationToken cancellationToken = default)
    {
        var current = currentCredentialData is null
            ? null
            : JsonSerializer.Deserialize<GitHubCredential>(currentCredentialData);
        var pat = await AnsiConsole.PromptAsync(
            new TextPrompt<string>("New GitHub personal access token:").Secret(), cancellationToken);
        return JsonSerializer.Serialize(new GitHubCredential
        {
            PersonalAccessToken = pat,
            Environment = current?.Environment ?? "Production",
        });
    }
}

// 7. Register in DI.
services.AddSingleton<GitHubAuthenticationService>();
services.AddSingleton<ICredentialCollector, GitHubCredentialCollector>();
services.AddSingleton<ICredentialSummaryProvider, GitHubCredentialSummaryProvider>();
services.AddSingleton<ICredentialReplacer, GitHubCredentialReplacer>();   // optional
```

That's everything. `my-cli accounts add` now shows `GitHub` as a provider option, stores an encrypted `GitHubCredential`, and `my-cli accounts list` renders the masked token.

See the companion [provider packages repo](https://github.com/StuartMeeks/NextIteration.SpectreConsole.Auth.Providers) for fuller examples (OAuth2 client-credentials, base-URL routing, actor-role scoping).

---

## Official provider packages

| Package | Provider | Auth style |
|---|---|---|
| [NextIteration.SpectreConsole.Auth.Providers.Adobe](https://www.nuget.org/packages/NextIteration.SpectreConsole.Auth.Providers.Adobe/) | Adobe IMS | OAuth2 client-credentials |
| [NextIteration.SpectreConsole.Auth.Providers.Airtable](https://www.nuget.org/packages/NextIteration.SpectreConsole.Auth.Providers.Airtable/) | Airtable | Personal access token (pass-through) |
| [NextIteration.SpectreConsole.Auth.Providers.SoftwareOne](https://www.nuget.org/packages/NextIteration.SpectreConsole.Auth.Providers.SoftwareOne/) | SoftwareOne | API token (pass-through, actor-scoped) |
| [NextIteration.SpectreConsole.Auth.Providers.GitHub](https://www.nuget.org/packages/NextIteration.SpectreConsole.Auth.Providers.GitHub/) | GitHub | Personal access token (pass-through) |

---

## Advanced

### Linux libsecret backend (experimental)

On Linux you can opt into storing credentials directly in the user's GNOME
Keyring via libsecret. Each credential becomes a Secret Service item, visible
and manageable via Seahorse.

```csharp
services.AddCredentialStore(opts =>
{
    opts.UseKeyring = true;
    opts.KeyringAppIdentifier = "com.mycompany.my-cli";
});
```

> ⚠️ **Experimental.** Requires a running Secret Service daemon — headless
> containers and SSH-only servers typically don't have one. Operations then
> throw with a clear message, *unless* the daemon is present but wants to
> prompt, in which case see the KWallet note below. `UseKeyring = true` on
> non-Linux platforms throws `PlatformNotSupportedException` at registration
> time.

**Validated against GNOME Keyring only.** KWallet's Secret Service shim
(`ksecretd`) was tested and does *not* work unattended (see
[#19](https://github.com/StuartMeeks/NextIteration.SpectreConsole.Auth/issues/19)):

- It does not provide the `session` collection that GNOME Keyring does, so
  `KeyringCollection = "session"` fails outright with *"No such object path
  `/org/freedesktop/secrets/aliases/session`"*.
- With the default collection it prompts to unlock the wallet. In a desktop KDE
  session a user can answer that; with no GUI the call **blocks indefinitely** —
  and cancelling does not rescue it. `ksecretd` emits the prompt's `Completed`
  signal with an `ao` payload where libsecret expects `o`, so libsecret abandons
  its prompt task *"without ever returning"* and the nested main loop never
  exits. The cancellation fires and cannot reach a task libsecret has already
  dropped, so this is an upstream incompatibility rather than something this
  backend can work around.

Treat KWallet as unsupported. Other Secret Service implementations are untested.

`UseKeyring` and `UseKeychain` are mutually exclusive — setting both throws.
The file-based backend remains the default when neither is set.

### macOS Keychain backend (experimental)

On macOS you can opt into storing credentials directly in the user's login
Keychain instead of in an encrypted file. Each credential becomes a
generic-password keychain item, visible and manageable via `Keychain
Access.app`. No `.keystore`, no AES, no file permissions — the Keychain
itself is the secret store.

```csharp
services.AddCredentialStore(opts =>
{
    opts.UseKeychain = true;
    opts.KeychainAppIdentifier = "com.mycompany.my-cli";
    // CredentialsDirectory is ignored when UseKeychain is set.
});
```

> ⚠️ **Experimental.** The Keychain backend is P/Invoked against
> `Security.framework` and exercised by a macOS CI runner, but hasn't yet
> been validated against diverse deployment environments. Opt in knowingly.
> `UseKeychain = true` on non-macOS platforms throws `PlatformNotSupportedException`
> at registration time; the file-based backend remains the default.

The `KeychainAppIdentifier` namespaces your CLI's keychain items so they
don't collide with other tools sharing the same login keychain. Use a
reverse-DNS string like `com.mycompany.my-cli`.

### Switching to DPAPI on Windows

`CredentialEncryptionFactory.Create(path)` returns the cross-platform backend by default. For DPAPI-backed storage on Windows, register both services yourself instead of calling `AddCredentialStore`:

```csharp
var credentialsDirectory = Path.Combine(userProfile, ".my-cli", "credentials");

services.AddSingleton<ICredentialEncryption>(_ => CredentialEncryptionFactory.CreateDpapi());
services.AddSingleton<ICredentialManager>(sp => new FileCredentialManager(
    sp.GetRequiredService<ICredentialEncryption>(),
    credentialsDirectory,
    sp.GetServices<ICredentialSummaryProvider>()));
```

`FileCredentialManager` takes its directory as a constructor argument, so it cannot be
registered by type — `AddSingleton<ICredentialManager, FileCredentialManager>()` throws
`Unable to resolve service for type 'System.String'` at resolution time. Passing
`GetServices<ICredentialSummaryProvider>()` is what keeps your provider columns in
`accounts list`; omit it and the table falls back to the generic columns.

### Multiple credentials per provider

You can store as many credentials per provider as you like. `accounts select` activates one at a time per provider — so `Adobe` production and `Adobe` sandbox live side-by-side, and a quick `accounts select <id>` swaps which one your auth service resolves.

### Updating a credential in place

A secret that rotates — a short-lived session cookie, an expiring personal access token, a
rotated client secret — doesn't need a new credential each time. `ReplaceCredentialAsync`
swaps the payload and keeps everything else, including the selection:

```csharp
var existing = (await manager.ListCredentialsAsync("Acis")).FirstOrDefault();
if (existing is not null)
{
    await manager.ReplaceCredentialAsync(existing.AccountId, newPayloadJson, cancellationToken);
}
else
{
    var id = await manager.AddCredentialAsync("Acis", "session", "Production", newPayloadJson, cancellationToken);
    await manager.SelectCredentialAsync(id, cancellationToken);
}
```

It returns `false` when no credential has that id. Each shipped backend updates in a single
write, so a failure partway can't lose the credential. If you implement `ICredentialManager`
yourself you don't have to implement this member: a default implementation built on
`ListCredentialsAsync` and `RestoreCredentialAsync` is inherited. That default is correct but
not atomic, so override it if your store can do better.

### Custom encryption backend

Implement `ICredentialEncryption` and register it **after** `AddCredentialStore`:

```csharp
services.AddCredentialStore(opts => { /* ... */ });
services.AddSingleton<ICredentialEncryption>(_ => new MyEncryption());   // must come second
```

Order matters and getting it wrong fails **silently**. `AddCredentialStore` registers its own
`ICredentialEncryption`, and the last registration of a service type is the one resolved — so
a custom backend registered *first* is quietly ignored and your credentials are encrypted with
the default one. There is no error to tell you, which is exactly the wrong failure mode for a
change made to strengthen encryption. Register after, and verify with
`provider.GetRequiredService<ICredentialEncryption>().GetType()` if in doubt — or run
`accounts info`, which names the encryption type the store is actually using.

---

## Requirements

- **.NET 8.0** or **.NET 10.0** (the package multi-targets `net8.0;net10.0`)
- **Spectre.Console** 0.57.2+ and **Spectre.Console.Cli** 0.57.2+
- **Microsoft.Extensions.DependencyInjection.Abstractions** — 8.0.2+ on `net8.0`,
  10.0.12+ on `net10.0`

Dependency floors are set per target framework, so a `net8.0` consumer is never dragged
off its own 8.0.x servicing line.

Everything else is transitive.

---

## Contributing

Issues and PRs welcome. Outstanding work is tracked in [GitHub issues](https://github.com/StuartMeeks/NextIteration.SpectreConsole.Auth/issues); there is
none open at the time of writing.

When contributing code, please keep the zero-warning, fully-documented public surface. `TreatWarningsAsErrors` is on for a reason.

---

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release notes.

---

## License

[MIT](LICENSE) © Stuart Meeks

Built for — and unaffiliated with — the excellent [Spectre.Console](https://github.com/spectreconsole/spectre.console) project.
