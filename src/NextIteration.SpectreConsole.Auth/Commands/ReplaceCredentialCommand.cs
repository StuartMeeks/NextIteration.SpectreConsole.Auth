using System.ComponentModel;

using NextIteration.SpectreConsole.Auth.Persistence;

using Spectre.Console;
using Spectre.Console.Cli;

namespace NextIteration.SpectreConsole.Auth.Commands
{
    /// <summary>
    /// Spectre.Console command for the <c>accounts replace</c> branch. Replaces a stored
    /// credential's secret in place, keeping its account id, name, environment, creation
    /// time and selection state.
    /// </summary>
    /// <remarks>
    /// Only credentials whose provider has registered an <see cref="ICredentialReplacer"/>
    /// are offered; replacing is opt-in per provider. DI constructor.
    /// </remarks>
    public sealed class ReplaceCredentialCommand(
        ICredentialManager credentialManager,
        IEnumerable<ICredentialReplacer> replacers) : AsyncCommand<ReplaceCredentialCommand.Settings>
    {
        private readonly ICredentialManager _credentialManager = credentialManager;
        private readonly IReadOnlyDictionary<string, ICredentialReplacer> _replacersByProvider = replacers.ToDictionary(
                r => r.ProviderName,
                StringComparer.OrdinalIgnoreCase);

        /// <inheritdoc />
        public override async Task<int> ExecuteAsync(CommandContext context, Settings settings, CancellationToken cancellationToken)
        {
            try
            {
                if (_replacersByProvider.Count == 0)
                {
                    AnsiConsole.MarkupLine("[red]No registered provider supports replacing credentials. Register an ICredentialReplacer in DI to enable it.[/]");
                    return 1;
                }

                var allCredentials = new List<CredentialSummary>();
                foreach (var provider in await _credentialManager.GetProviderNamesAsync(cancellationToken).ConfigureAwait(false))
                {
                    allCredentials.AddRange(await _credentialManager.ListCredentialsAsync(provider, cancellationToken).ConfigureAwait(false));
                }

                CredentialSummary target;
                if (!string.IsNullOrWhiteSpace(settings.AccountId))
                {
                    var match = allCredentials.FirstOrDefault(c => c.AccountId.Equals(settings.AccountId, StringComparison.OrdinalIgnoreCase));
                    if (match is null)
                    {
                        AnsiConsole.MarkupLine("[red]Credential not found.[/]");
                        return 1;
                    }

                    if (!_replacersByProvider.ContainsKey(match.ProviderName))
                    {
                        AnsiConsole.MarkupLine($"[red]Provider '{Markup.Escape(match.ProviderName)}' does not support replacing credentials.[/]");
                        return 1;
                    }

                    target = match;
                }
                else
                {
                    var candidates = allCredentials.Where(c => _replacersByProvider.ContainsKey(c.ProviderName)).ToList();
                    if (candidates.Count == 0)
                    {
                        AnsiConsole.MarkupLine("[yellow]No credentials found for a provider that supports replacing them.[/]");
                        return 0;
                    }

                    var choices = candidates.Select(c =>
                        $"{Markup.Escape(c.AccountName)} ({Markup.Escape(c.ProviderName)} - {CommandFormatting.ShortId(c.AccountId)}) {(c.IsSelected ? "[green](selected)[/]" : "")}").ToArray();

                    var selectedChoice = await AnsiConsole.PromptAsync(new SelectionPrompt<string>()
                            .Title("Select credential to [green]replace[/]:")
                            .AddChoices(choices), cancellationToken).ConfigureAwait(false);

                    target = candidates[Array.IndexOf(choices, selectedChoice)];
                }

                var current = await ReadCurrentAsync(target, cancellationToken).ConfigureAwait(false);
                var replacement = await _replacersByProvider[target.ProviderName]
                    .CollectReplacementAsync(current, cancellationToken).ConfigureAwait(false);

                if (!await _credentialManager.ReplaceCredentialAsync(target.AccountId, replacement, cancellationToken).ConfigureAwait(false))
                {
                    AnsiConsole.MarkupLine("[red]Credential not found.[/]");
                    return 1;
                }

                AnsiConsole.MarkupLine($"[green]Replaced credential {Markup.Escape(target.AccountName)} ({Markup.Escape(target.AccountId)}).[/]");
                return 0;
            }
            catch (Exception ex)
            {
                CommandErrorReporter.Report(ex, "Error replacing credential", settings.Verbose);
                return 1;
            }
        }

        /// <summary>
        /// Reads the credential's current payload for the replacer, or <see langword="null"/>
        /// when it cannot be read here. The file backend throws
        /// <see cref="InvalidOperationException"/> for ciphertext this machine's keystore
        /// cannot open; that credential is exactly one a user may want to repair by
        /// replacing it, so it is not treated as an error.
        /// </summary>
        private async Task<string?> ReadCurrentAsync(CredentialSummary target, CancellationToken cancellationToken)
        {
            try
            {
                return await _credentialManager.GetCredentialByIdAsync(target.ProviderName, target.AccountId, cancellationToken).ConfigureAwait(false);
            }
            catch (InvalidOperationException)
            {
                return null;
            }
        }

        /// <summary>CLI settings for <c>accounts replace</c>.</summary>
        public sealed class Settings : AccountsCommandSettings
        {
            /// <summary>
            /// ID of the credential to replace. If omitted, the user is prompted to pick
            /// from the credentials whose provider supports replacement.
            /// </summary>
            [CommandArgument(0, "[ACCOUNT_ID]")]
            [Description("The ID of the credential to replace")]
            public string? AccountId { get; set; }
        }
    }
}
