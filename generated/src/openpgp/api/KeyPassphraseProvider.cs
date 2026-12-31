namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial interface IKeyPassphraseProvider {
	/// <summary>
	/// Return the passphrase for the given key.
	/// This callback is only fired, if the key is locked and a passphrase is required to unlock it.
	/// Returning null means, that the passphrase is not available.
	/// The returned array remains owned by the provider; a caller that needs to zeroize the
	/// passphrase after use must clone it first.
	/// </summary>
	/// <param name="key">the locked (sub-)key.</param>
	/// <returns>passphrase or null</returns>
	char[] GetKeyPassword(OpenPgpKey.OpenPgpSecretKey key);

	public partial class DefaultKeyPassphraseProvider : IKeyPassphraseProvider {
		internal readonly Map<OpenPgpKey.OpenPgpSecretKey, char[]> passphraseMap = new HashMap<OpenPgpKey.OpenPgpSecretKey, char[]>();

		internal readonly List<char[]> allPassphrases = new ArrayList<char[]>();

		internal IKeyPassphraseProvider callback;

		public DefaultKeyPassphraseProvider() {
		}

		public DefaultKeyPassphraseProvider(OpenPgpKey key, char[] passphrase) {
			allPassphrases.Add(passphrase);
			for (Iterator<object> it = key.SecretKeys.Values().Iterator(); it.HasNext(); ) {
				OpenPgpKey.OpenPgpSecretKey subkey = (OpenPgpKey.OpenPgpSecretKey)it.Next();
				passphraseMap.Put(subkey, passphrase);
			}
		}

		public virtual char[] GetKeyPassword(OpenPgpKey.OpenPgpSecretKey key) {
			if (!key.IsLocked) {
				passphraseMap.Put(key, null);
				return null;
			}
			char[] passphrase = passphraseMap.Get(key);
			if (passphrase != null) {
				return passphrase;
			}
			foreach (char[] knownPassphrase in allPassphrases) {
				if (key.IsPassphraseCorrect(knownPassphrase)) {
					AddPassphrase(key, knownPassphrase);
					return knownPassphrase;
				}
			}
			if (callback != null) {
				passphrase = callback.GetKeyPassword(key);
				AddPassphrase(key, passphrase);
			}
			return passphrase;
		}

		public virtual IKeyPassphraseProvider.DefaultKeyPassphraseProvider AddPassphrase(char[] passphrase) {
			bool found = false;
			for (Iterator<object> it = allPassphrases.Iterator(); it.HasNext(); ) {
				char[] existing = (char[])it.Next();
				found |= (Arrays.AreEqual(existing, passphrase));
			}
			if (!found) {
				allPassphrases.Add(passphrase);
			}
			return this;
		}

		public virtual IKeyPassphraseProvider.DefaultKeyPassphraseProvider AddPassphrase(OpenPgpKey key, char[] passphrase) {
			foreach (OpenPgpKey.OpenPgpSecretKey subkey in key.SecretKeys.Values()) {
				if (!subkey.IsLocked) {
					passphraseMap.Put(subkey, null);
					continue;
				}
				char[] existentPassphrase = passphraseMap.Get(subkey);
				if (existentPassphrase == null || !subkey.IsPassphraseCorrect(existentPassphrase)) {
					passphraseMap.Put(subkey, passphrase);
				}
			}
			return this;
		}

		public virtual IKeyPassphraseProvider.DefaultKeyPassphraseProvider AddPassphrase(OpenPgpKey.OpenPgpSecretKey key, char[] passphrase) {
			if (!key.IsLocked) {
				passphraseMap.Put(key, null);
				return this;
			}
			passphraseMap.Put(key, passphrase);
			return this;
		}

		public virtual IKeyPassphraseProvider.DefaultKeyPassphraseProvider SetMissingPassphraseCallback(IKeyPassphraseProvider callback) {
			this.callback = callback;
			return this;
		}
	}
}

public sealed class IKeyPassphraseProviderLambda(System.Func<OpenPgpKey.OpenPgpSecretKey, char[]> body) : IKeyPassphraseProvider {
	public char[] GetKeyPassword(OpenPgpKey.OpenPgpSecretKey a0) {
		return body(a0);
	}
}
