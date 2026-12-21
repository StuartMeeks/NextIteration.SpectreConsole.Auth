namespace NextIteration.SpectreConsole.Auth.Commands
{
    /// <summary>
    /// Optional provider-specific contributor that lets <c>accounts replace</c> update a
    /// stored credential's secret in place. Register one implementation per provider in DI,
    /// alongside its <see cref="ICredentialCollector"/>, to opt that provider in.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Implementing this is optional. A provider that registers none is simply not offered
    /// by <c>accounts replace</c>; its credentials can still be updated programmatically
    /// with <see cref="Persistence.ICredentialManager.ReplaceCredentialAsync"/>.
    /// </para>
    /// <para>
    /// Opt in when the credential carries a secret that rotates — a short-lived session
    /// cookie, a personal access token, a client secret. Unlike
    /// <see cref="ICredentialCollector.CollectAsync"/>, which builds a credential from
    /// nothing, a replacer is given the current payload, so it can prompt for only the part
    /// that changes and carry the rest across unchanged. It returns no environment: a
    /// replacement keeps the credential's environment, along with its account id, name,
    /// creation time and selection state.
    /// </para>
    /// </remarks>
    public interface ICredentialReplacer
    {
        /// <summary>
        /// The provider this replacer handles. Matched case-insensitively against the stored
        /// credential's provider name, and should be the same value its
        /// <see cref="ICredentialCollector.ProviderName"/> returns.
        /// </summary>
        string ProviderName { get; }

        /// <summary>
        /// Prompts the user for the new secret and returns the complete serialized
        /// credential payload to store in place of the current one.
        /// </summary>
        /// <param name="currentCredentialData">
        /// The credential's current decrypted JSON payload, or <see langword="null"/> when it
        /// cannot be read on this machine — for example, a file-backend credential copied from
        /// another machine whose keystore cannot open it. Replacing an unreadable credential is
        /// a legitimate way to repair it, so a replacer should handle <see langword="null"/>
        /// by prompting for everything the payload needs, rather than by failing.
        /// </param>
        /// <param name="cancellationToken">
        /// Cancels the prompts. Pass it to Spectre.Console's <c>PromptAsync</c> /
        /// <c>ConfirmAsync</c> overloads, as for <see cref="ICredentialCollector.CollectAsync"/>.
        /// </param>
        /// <returns>The new plaintext JSON payload. It is protected by the store on write.</returns>
        Task<string> CollectReplacementAsync(string? currentCredentialData, CancellationToken cancellationToken = default);
    }
}
