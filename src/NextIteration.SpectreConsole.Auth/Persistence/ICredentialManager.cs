using NextIteration.SpectreConsole.Auth.Commands;

namespace NextIteration.SpectreConsole.Auth.Persistence
{
    /// <summary>
    /// Storage interface for encrypted credentials. The default
    /// implementation is <see cref="FileCredentialManager"/>, registered
    /// automatically by <c>AddCredentialStore</c>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Every member accepts a <see cref="CancellationToken"/>.</b> Implementations backed
    /// by an OS secret store must honour it: the Secret Service contract permits an
    /// implementation to prompt (to unlock a collection, say) before serving a request, and a
    /// synchronous call that cannot be cancelled then blocks with no way out (#74).
    /// </para>
    /// <para>
    /// Honouring the token is not a guarantee that every block is escapable. The libsecret
    /// backend wires the token to a <c>GCancellable</c>, which libsecret observes for its own
    /// D-Bus work — but a Secret Service implementation that breaks libsecret's prompt
    /// machinery can still wedge it beyond the reach of cancellation. See the remarks on
    /// <c>LibsecretCredentialManager</c> for a case where exactly that happens.
    /// </para>
    /// <para>
    /// <b>Provider names are matched case-insensitively</b> and stored as supplied.
    /// A credential added as <c>Adobe</c> is found by a lookup for <c>adobe</c>, and
    /// the spelling the caller used is what <see cref="CredentialSummary.ProviderName"/>
    /// reports back. Implementations must honour this: it was previously unstated, and
    /// the three shipped backends disagreed — the file backend matched case-insensitively
    /// while the Keychain and libsecret backends keyed on the exact spelling, so the same
    /// call returned a credential on one backend and nothing on another (#49).
    /// </para>
    /// <para>
    /// One documented difference remains between backends. If a store somehow holds two
    /// spellings of the same provider (<c>Adobe</c> and <c>adobe</c> both added), the file
    /// backend lists credentials under both, while the OS-native backends resolve to one
    /// stored spelling and list only that one. Reaching that state requires deliberately
    /// adding a provider twice under different casing; the normal path cannot, because a
    /// provider's name comes from a single <c>ICredential.ProviderName</c> constant.
    /// </para>
    /// </remarks>
    public interface ICredentialManager
    {
        /// <summary>
        /// Lists all stored credentials for a specific provider.
        /// </summary>
        /// <param name="providerName">The provider (e.g. <c>Adobe</c>).</param>
        /// <param name="cancellationToken">Cancels the operation; see the interface remarks.</param>
        Task<IEnumerable<CredentialSummary>> ListCredentialsAsync(string providerName, CancellationToken cancellationToken = default);

        /// <summary>
        /// Stores a new credential and returns its generated account ID.
        /// </summary>
        /// <param name="providerName">Provider (e.g. <c>Adobe</c>).</param>
        /// <param name="accountName">User-supplied display name for the credential.</param>
        /// <param name="environment">Environment the credential targets (e.g. <c>Production</c>).</param>
        /// <param name="credentialData">Plaintext JSON payload to encrypt and persist.</param>
        /// <returns>The account ID assigned to the new credential (a GUID).</returns>
        /// <param name="cancellationToken">Cancels the operation; see the interface remarks.</param>
        Task<string> AddCredentialAsync(string providerName, string accountName, string environment, string credentialData, CancellationToken cancellationToken = default);

        /// <summary>
        /// Deletes a credential by its account ID, and clears any selection
        /// that pointed to it.
        /// </summary>
        /// <returns><see langword="true"/> if the credential existed and was deleted.</returns>
        Task<bool> DeleteCredentialAsync(string accountId, CancellationToken cancellationToken = default);

        /// <summary>
        /// Marks the credential as the active one for its provider. Exactly
        /// one credential per provider may be selected at a time.
        /// </summary>
        /// <returns><see langword="true"/> if the credential was found and selected.</returns>
        Task<bool> SelectCredentialAsync(string accountId, CancellationToken cancellationToken = default);

        /// <summary>
        /// Returns the decrypted JSON payload of the currently selected
        /// credential for <paramref name="providerName"/>, or
        /// <see langword="null"/> if no credential is selected.
        /// </summary>
        Task<string?> GetSelectedCredentialAsync(string providerName, CancellationToken cancellationToken = default);

        /// <summary>
        /// Returns the decrypted JSON payload of a specific credential by
        /// its account id, without changing which credential is currently
        /// selected. Use this when you need to read a non-active credential
        /// (e.g. to resolve one of several stored credentials at runtime by
        /// some lookup key) — it's the non-mutating counterpart to
        /// <see cref="GetSelectedCredentialAsync"/>.
        /// </summary>
        /// <param name="providerName">The provider (e.g. <c>Adobe</c>).</param>
        /// <param name="accountId">The account id (GUID) returned by <see cref="AddCredentialAsync"/>.</param>
        /// <returns>
        /// The decrypted JSON payload, or <see langword="null"/> if no
        /// credential with that account id exists for the given provider.
        /// </returns>
        /// <param name="cancellationToken">Cancels the operation; see the interface remarks.</param>
        Task<string?> GetCredentialByIdAsync(string providerName, string accountId, CancellationToken cancellationToken = default);

        /// <summary>
        /// Returns the set of provider names that currently have at least
        /// one stored credential.
        /// </summary>
        Task<IEnumerable<string>> GetProviderNamesAsync(CancellationToken cancellationToken = default);

        /// <summary>
        /// Enumerates the stored credentials across all providers whose payload can
        /// be read, each with its <b>decrypted</b> payload and current selection
        /// state. This is the read half of the export/import feature and the
        /// counterpart to <see cref="RestoreCredentialAsync"/>.
        /// </summary>
        /// <returns>
        /// A snapshot of the readable stored credentials as
        /// <see cref="CredentialExport"/> records. The list is empty when nothing is
        /// stored, or when nothing stored can be read.
        /// </returns>
        /// <remarks>
        /// <para>
        /// Unlike <see cref="CredentialSummary"/>, the returned records carry
        /// the plaintext <see cref="CredentialExport.CredentialData"/>. Handle
        /// the result as secret material: never log it and don't persist it
        /// unencrypted.
        /// </para>
        /// <para>
        /// <b>Implementations must omit a credential they cannot read</b> — one whose
        /// ciphertext fails to decrypt, or whose secret does not load from an OS store
        /// — rather than returning it with an empty
        /// <see cref="CredentialExport.CredentialData"/>. The result is serialised into
        /// portable archives, where an empty payload is indistinguishable from a real
        /// one and silently overwrites the genuine secret on the next restore. This
        /// means the returned count can be lower than the number of stored credentials;
        /// callers that need to report the shortfall should compare against
        /// <see cref="ListCredentialsAsync"/>, which reads metadata only.
        /// </para>
        /// </remarks>
        Task<IReadOnlyList<CredentialExport>> ExportCredentialsAsync(CancellationToken cancellationToken = default);

        /// <summary>
        /// Recreates a credential from an export record, preserving its
        /// <see cref="CredentialExport.AccountId"/>, its
        /// <see cref="CredentialExport.CreatedAt"/> (where the backend allows
        /// it), and its selection state. Any existing credential with the same
        /// <see cref="CredentialExport.ProviderName"/> and
        /// <see cref="CredentialExport.AccountId"/> is replaced.
        /// </summary>
        /// <param name="credential">
        /// The record to restore. Its <see cref="CredentialExport.CredentialData"/>
        /// is the plaintext payload and is re-protected by the backend on write.
        /// </param>
        /// <remarks>
        /// The record's <see cref="CredentialExport.ProviderName"/> and
        /// <see cref="CredentialExport.AccountId"/> are validated before use —
        /// this method is fed from imported archives, which are untrusted input.
        /// The macOS Keychain backend assigns its own creation timestamp, so a
        /// restored item's <see cref="CredentialExport.CreatedAt"/> is not
        /// preserved there.
        /// </remarks>
        /// <param name="cancellationToken">Cancels the operation; see the interface remarks.</param>
        Task RestoreCredentialAsync(CredentialExport credential, CancellationToken cancellationToken = default);

        /// <summary>
        /// Replaces the payload of an existing credential, keeping its account id,
        /// account name, provider, environment, creation time and selection state.
        /// </summary>
        /// <param name="accountId">The account id (GUID) of the credential to update.</param>
        /// <param name="credentialData">The new plaintext JSON payload to protect and persist.</param>
        /// <param name="cancellationToken">Cancels the operation; see the interface remarks.</param>
        /// <returns>
        /// <see langword="true"/> if the credential existed and its payload was replaced;
        /// <see langword="false"/> if no credential has that id, or the id is not a GUID.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="credentialData"/> is <see langword="null"/>.</exception>
        /// <remarks>
        /// <para>
        /// This is the update path for a rotating secret — a session cookie, a personal access
        /// token about to expire, a client secret being rotated. Unlike delete-then-add it keeps
        /// the account id, so a selected credential stays selected and the next
        /// <see cref="GetSelectedCredentialAsync"/> returns the new payload. Unlike
        /// <see cref="RestoreCredentialAsync"/> it does not need a full
        /// <see cref="CredentialExport"/>, and it never creates a credential that did not exist.
        /// </para>
        /// <para>
        /// The credential is looked up by account id alone, like
        /// <see cref="DeleteCredentialAsync"/> and <see cref="SelectCredentialAsync"/>, and a
        /// malformed id is reported the same way they report it: <see langword="false"/>, not
        /// an exception.
        /// </para>
        /// <para>
        /// <b>Implementing this member is optional.</b> It was added in 2.4.0 with a default
        /// implementation so that existing implementations of this interface keep compiling. The
        /// default finds the credential through <see cref="GetProviderNamesAsync"/> and
        /// <see cref="ListCredentialsAsync"/>, then writes it back through
        /// <see cref="RestoreCredentialAsync"/> with the new payload. That is correct but not
        /// atomic with respect to other writers: a credential deleted or re-selected between the
        /// lookup and the write can be resurrected or re-selected. The three shipped backends
        /// override it with a single in-place update. Implementations should do the same where
        /// their store allows it.
        /// </para>
        /// </remarks>
        async Task<bool> ReplaceCredentialAsync(string accountId, string credentialData, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(credentialData);
            if (string.IsNullOrWhiteSpace(accountId) || !Guid.TryParse(accountId, out _))
            {
                return false;
            }

            foreach (var provider in await GetProviderNamesAsync(cancellationToken).ConfigureAwait(false))
            {
                var credentials = await ListCredentialsAsync(provider, cancellationToken).ConfigureAwait(false);
                var existing = credentials.FirstOrDefault(c => c.AccountId.Equals(accountId, StringComparison.OrdinalIgnoreCase));
                if (existing is null)
                {
                    continue;
                }

                await RestoreCredentialAsync(new CredentialExport
                {
                    AccountId = existing.AccountId,
                    AccountName = existing.AccountName,
                    ProviderName = existing.ProviderName,
                    Environment = existing.Environment,
                    CredentialData = credentialData,
                    CreatedAt = existing.CreatedAt,
                    IsSelected = existing.IsSelected,
                }, cancellationToken).ConfigureAwait(false);

                return true;
            }

            return false;
        }
    }

    /// <summary>
    /// Non-sensitive metadata about a stored credential, suitable for
    /// display in the <c>accounts list</c> command. The encrypted payload
    /// itself is never exposed through this type.
    /// </summary>
    public class CredentialSummary
    {
        /// <summary>Unique GUID assigned at creation time.</summary>
        public required string AccountId { get; init; }

        /// <summary>User-supplied display name.</summary>
        public required string AccountName { get; init; }

        /// <summary>Provider this credential belongs to.</summary>
        public required string ProviderName { get; init; }

        /// <summary>Environment the credential targets.</summary>
        public required string Environment { get; init; }

        /// <summary>Timestamp at which the credential was added.</summary>
        public required DateTime CreatedAt { get; init; }

        /// <summary>
        /// True when this credential is the currently active one for its provider.
        /// </summary>
        public required bool IsSelected { get; init; }

        /// <summary>
        /// Provider-specific label/value pairs projected from the decrypted
        /// credential by the registered <see cref="ICredentialSummaryProvider"/>.
        /// Empty when no summary provider is registered for this provider, and
        /// also when the payload could not be decrypted — see
        /// <see cref="IsDecryptable"/> to tell those apart.
        /// </summary>
        public IReadOnlyList<KeyValuePair<string, string>> DisplayFields { get; init; } = [];

        /// <summary>
        /// Display hint: <see langword="false"/> when this credential's provider
        /// columns could not be produced, so <see cref="DisplayFields"/> is empty for
        /// that reason rather than because no summary provider is registered. Either
        /// the payload itself was unavailable — it failed to decrypt (file backend) or
        /// did not load from the OS store (Keychain, libsecret) — or the registered
        /// <see cref="ICredentialSummaryProvider"/> threw while projecting it.
        /// </summary>
        /// <remarks>
        /// This is not a guarantee that the payload <em>is</em> readable. The
        /// payload is only read when an <see cref="ICredentialSummaryProvider"/> is
        /// registered for the provider; with none registered nothing is decrypted
        /// and this stays <see langword="true"/> even for an unreadable credential.
        /// Callers that must know for certain should attempt
        /// <see cref="ICredentialManager.GetCredentialByIdAsync"/>, which throws on
        /// an unreadable payload rather than hiding it.
        /// </remarks>
        public bool IsDecryptable { get; init; } = true;
    }

    /// <summary>
    /// A full-fidelity, portable snapshot of a single stored credential,
    /// including its <b>decrypted</b> payload. Produced by
    /// <see cref="ICredentialManager.ExportCredentialsAsync"/> and consumed by
    /// <see cref="ICredentialManager.RestoreCredentialAsync"/> to move
    /// credentials between machines.
    /// </summary>
    /// <remarks>
    /// This type carries secret material in <see cref="CredentialData"/>.
    /// Callers that serialise it — for example the <c>accounts export</c>
    /// command — must encrypt the result before it touches disk; the built-in
    /// export path protects it with a user-supplied passphrase.
    /// </remarks>
    public sealed class CredentialExport
    {
        /// <summary>Unique GUID assigned at the credential's original creation time.</summary>
        public required string AccountId { get; init; }

        /// <summary>User-supplied display name.</summary>
        public required string AccountName { get; init; }

        /// <summary>Provider this credential belongs to.</summary>
        public required string ProviderName { get; init; }

        /// <summary>Environment the credential targets.</summary>
        public required string Environment { get; init; }

        /// <summary>
        /// The decrypted, plaintext credential payload (the same JSON that was
        /// passed to <see cref="ICredentialManager.AddCredentialAsync"/>).
        /// </summary>
        public required string CredentialData { get; init; }

        /// <summary>Timestamp at which the credential was originally added.</summary>
        public required DateTime CreatedAt { get; init; }

        /// <summary>
        /// True when this credential was the active one for its provider at
        /// export time. A restored credential with this set is re-selected.
        /// </summary>
        public required bool IsSelected { get; init; }
    }
}
