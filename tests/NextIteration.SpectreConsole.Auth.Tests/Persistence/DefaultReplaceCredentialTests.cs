using NextIteration.SpectreConsole.Auth.Persistence;

using Xunit;

namespace NextIteration.SpectreConsole.Auth.Tests.Persistence
{
    /// <summary>
    /// Covers the default implementation of <see cref="ICredentialManager.ReplaceCredentialAsync"/>,
    /// the one a third-party implementation inherits when it does not override the member.
    /// The shipped backends all override it, so nothing else exercises this path.
    /// </summary>
    public sealed class DefaultReplaceCredentialTests
    {
        [Fact]
        public async Task ReplacesPayload_AndPreservesEverythingElse()
        {
            var store = new InMemoryCredentialManager();
            ICredentialManager manager = store;
            var id = await manager.AddCredentialAsync("Acis", "session", "Production", "{\"cookie\":\"old\"}");
            Assert.True(await manager.SelectCredentialAsync(id));
            var before = Assert.Single(await manager.ListCredentialsAsync("Acis"));

            Assert.True(await manager.ReplaceCredentialAsync(id, "{\"cookie\":\"new\"}"));

            Assert.Equal("{\"cookie\":\"new\"}", await manager.GetSelectedCredentialAsync("Acis"));
            Assert.Equal("{\"cookie\":\"new\"}", await manager.GetCredentialByIdAsync("Acis", id));
            var after = Assert.Single(await manager.ListCredentialsAsync("Acis"));
            Assert.Equal(before.AccountId, after.AccountId);
            Assert.Equal(before.AccountName, after.AccountName);
            Assert.Equal(before.ProviderName, after.ProviderName);
            Assert.Equal(before.Environment, after.Environment);
            Assert.Equal(before.CreatedAt, after.CreatedAt);
            Assert.True(after.IsSelected);
            Assert.Equal(1, store.RestoreCalls);
        }

        [Fact]
        public async Task DoesNotSelect_ACredentialThatWasNotSelected()
        {
            ICredentialManager manager = new InMemoryCredentialManager();
            var selected = await manager.AddCredentialAsync("Acis", "a", "Production", "{}");
            var other = await manager.AddCredentialAsync("Acis", "b", "Production", "{\"k\":\"old\"}");
            Assert.True(await manager.SelectCredentialAsync(selected));

            Assert.True(await manager.ReplaceCredentialAsync(other, "{\"k\":\"new\"}"));

            Assert.Equal("{}", await manager.GetSelectedCredentialAsync("Acis"));
            Assert.Equal("{\"k\":\"new\"}", await manager.GetCredentialByIdAsync("Acis", other));
        }

        [Fact]
        public async Task UnknownId_ReturnsFalse_AndWritesNothing()
        {
            var store = new InMemoryCredentialManager();
            ICredentialManager manager = store;
            _ = await manager.AddCredentialAsync("Acis", "session", "Production", "{}");

            Assert.False(await manager.ReplaceCredentialAsync(Guid.NewGuid().ToString(), "{\"k\":\"new\"}"));

            Assert.Equal(0, store.RestoreCalls);
        }

        [Theory]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData("not-a-guid")]
        public async Task InvalidId_ReturnsFalse_WithoutTouchingTheStore(string accountId)
        {
            var store = new InMemoryCredentialManager();
            ICredentialManager manager = store;

            Assert.False(await manager.ReplaceCredentialAsync(accountId, "{}"));

            Assert.Equal(0, store.ProviderNameCalls);
            Assert.Equal(0, store.RestoreCalls);
        }

        [Fact]
        public async Task NullPayload_Throws()
        {
            ICredentialManager manager = new InMemoryCredentialManager();
            var id = await manager.AddCredentialAsync("Acis", "session", "Production", "{}");

            _ = await Assert.ThrowsAsync<ArgumentNullException>(() => manager.ReplaceCredentialAsync(id, null!));
        }

        [Fact]
        public async Task HonoursCancellation()
        {
            ICredentialManager manager = new InMemoryCredentialManager();
            var id = await manager.AddCredentialAsync("Acis", "session", "Production", "{}");
            using var cts = new CancellationTokenSource();
            await cts.CancelAsync();

            _ = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => manager.ReplaceCredentialAsync(id, "{}", cts.Token));
        }

        /// <summary>
        /// A deliberately minimal store that implements every member except
        /// <see cref="ICredentialManager.ReplaceCredentialAsync"/>, exactly as an
        /// implementation written against 2.3.0 would.
        /// </summary>
        private sealed class InMemoryCredentialManager : ICredentialManager
        {
            private readonly List<CredentialExport> _items = [];
            private readonly Dictionary<string, string> _selections = new(StringComparer.OrdinalIgnoreCase);

            public int RestoreCalls { get; private set; }

            public int ProviderNameCalls { get; private set; }

            public Task<IEnumerable<CredentialSummary>> ListCredentialsAsync(string providerName, CancellationToken cancellationToken = default)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return Task.FromResult<IEnumerable<CredentialSummary>>([.. _items
                    .Where(i => i.ProviderName.Equals(providerName, StringComparison.OrdinalIgnoreCase))
                    .Select(i => new CredentialSummary
                    {
                        AccountId = i.AccountId,
                        AccountName = i.AccountName,
                        ProviderName = i.ProviderName,
                        Environment = i.Environment,
                        CreatedAt = i.CreatedAt,
                        IsSelected = IsSelected(i),
                    })]);
            }

            public Task<string> AddCredentialAsync(string providerName, string accountName, string environment, string credentialData, CancellationToken cancellationToken = default)
            {
                var id = Guid.NewGuid().ToString();
                _items.Add(new CredentialExport
                {
                    AccountId = id,
                    AccountName = accountName,
                    ProviderName = providerName,
                    Environment = environment,
                    CredentialData = credentialData,
                    CreatedAt = new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc),
                    IsSelected = false,
                });
                return Task.FromResult(id);
            }

            public Task<bool> DeleteCredentialAsync(string accountId, CancellationToken cancellationToken = default) =>
                Task.FromResult(_items.RemoveAll(i => i.AccountId == accountId) > 0);

            public Task<bool> SelectCredentialAsync(string accountId, CancellationToken cancellationToken = default)
            {
                var item = _items.FirstOrDefault(i => i.AccountId == accountId);
                if (item is null)
                {
                    return Task.FromResult(false);
                }

                _selections[item.ProviderName] = accountId;
                return Task.FromResult(true);
            }

            public Task<string?> GetSelectedCredentialAsync(string providerName, CancellationToken cancellationToken = default) =>
                Task.FromResult(_selections.TryGetValue(providerName, out var id)
                    ? _items.FirstOrDefault(i => i.AccountId == id)?.CredentialData
                    : null);

            public Task<string?> GetCredentialByIdAsync(string providerName, string accountId, CancellationToken cancellationToken = default) =>
                Task.FromResult(_items.FirstOrDefault(i => i.AccountId == accountId)?.CredentialData);

            public Task<IEnumerable<string>> GetProviderNamesAsync(CancellationToken cancellationToken = default)
            {
                cancellationToken.ThrowIfCancellationRequested();
                ProviderNameCalls++;
                return Task.FromResult<IEnumerable<string>>([.. _items.Select(i => i.ProviderName).Distinct(StringComparer.OrdinalIgnoreCase)]);
            }

            public Task<IReadOnlyList<CredentialExport>> ExportCredentialsAsync(CancellationToken cancellationToken = default) =>
                Task.FromResult<IReadOnlyList<CredentialExport>>([.. _items]);

            public Task RestoreCredentialAsync(CredentialExport credential, CancellationToken cancellationToken = default)
            {
                cancellationToken.ThrowIfCancellationRequested();
                RestoreCalls++;
                _ = _items.RemoveAll(i => i.ProviderName.Equals(credential.ProviderName, StringComparison.OrdinalIgnoreCase)
                    && i.AccountId == credential.AccountId);
                _items.Add(credential);
                if (credential.IsSelected)
                {
                    _selections[credential.ProviderName] = credential.AccountId;
                }

                return Task.CompletedTask;
            }

            private bool IsSelected(CredentialExport item) =>
                _selections.TryGetValue(item.ProviderName, out var id) && id == item.AccountId;
        }
    }
}
