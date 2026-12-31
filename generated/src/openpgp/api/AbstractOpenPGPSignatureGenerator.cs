namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using IPgpContentSignerBuilder = Org.BouncyCastle.Bcpg.OpenPgp.IPgpContentSignerBuilder;
using IPgpContentSignerBuilderProviderFactory = Org.BouncyCastle.Bcpg.OpenPgp.Api.Operator.IPgpContentSignerBuilderProviderFactory;
using KeyPassphraseException = Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception.KeyPassphraseException;
using PgpContentSignerBuilderProvider = Org.BouncyCastle.Bcpg.OpenPgp.PgpContentSignerBuilderProvider;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpKeyPair = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPair;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PgpSignatureGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureGenerator;

/// <summary>
/// Base class of the signature generators of the API: what they share in signing with a key that is either
/// unlocked with a passphrase or held externally, on a card or token.
/// </summary>
public abstract partial class AbstractOpenPgpSignatureGenerator {
	protected readonly IOpenPgpPolicy policy;

	protected readonly OpenPgpImplementation implementation;

	protected readonly Set<IPgpContentSignerBuilderProviderFactory> customContentSignerBuilderProviderFactories = new LinkedHashSet<IPgpContentSignerBuilderProviderFactory>();

	public AbstractOpenPgpSignatureGenerator(OpenPgpImplementation implementation, IOpenPgpPolicy policy) {
		this.implementation = implementation;
		this.policy = policy;
	}

	/// <summary>
	/// Add a custom <see cref="IPgpContentSignerBuilderProviderFactory"/> for external key signing.
	/// This is useful to allow e.g. signing with keys stored on hardware tokens or smart cards.
	/// </summary>
	/// <param name="factory">custom factory</param>
	protected virtual void DoAddCustomPGPContentSignerBuilderProviderFactory(IPgpContentSignerBuilderProviderFactory factory) {
		customContentSignerBuilderProviderFactories.Add(factory);
	}

	/// <summary>
	/// Return a signature generator for a signature by the given key: unlocked with the passphrase provider, or
	/// for a key held externally, by one of the custom factories.
	/// </summary>
	/// <param name="parameters">signature parameters</param>
	/// <param name="signingKey">signing key</param>
	/// <param name="passphraseProvider">provider of the key's passphrase, or of the PIN of the card or token holding it</param>
	/// <returns>initialised signature generator</returns>
	/// <exception cref="PgpException">if the key cannot be unlocked, or no factory can sign for an external key</exception>
	protected virtual PgpSignatureGenerator InitSignatureGenerator(SignatureParameters parameters, OpenPgpKey.OpenPgpSecretKey signingKey, IKeyPassphraseProvider passphraseProvider) {
		if (parameters == null) {
			throw new System.InvalidOperationException("SignatureParameters MUST NOT be null.");
		}
		if (signingKey.PGPSecretKey.IsExternalKey) {
			return InitExternalSignatureGenerator(parameters, signingKey, passphraseProvider, null);
		}
		char[] passphrase = passphraseProvider.GetKeyPassword(signingKey);
		PgpKeyPair unlockedKey = signingKey.Unlock(passphrase).KeyPair;
		if (unlockedKey == null) {
			throw new KeyPassphraseException(signingKey, new PgpException("Cannot unlock secret key."));
		}
		return Utils.GetPgpSignatureGenerator(implementation, signingKey.PGPPublicKey, unlockedKey.PrivateKey, parameters, parameters.SignatureCreationTime, null);
	}

	/// <summary>
	/// Return a signature generator for a key held externally, from the first custom factory that has the key.
	/// The operation, if any, is applied to the hashed subpackets before the function the parameters carry.
	/// </summary>
	internal virtual PgpSignatureGenerator InitExternalSignatureGenerator(SignatureParameters parameters, OpenPgpKey.OpenPgpSecretKey signingKey, IKeyPassphraseProvider passphraseProvider, Utils.IHashedSubpacketsOperation operation) {
		PgpPublicKey publicKey = signingKey.PGPPublicKey;
		for (Iterator<IPgpContentSignerBuilderProviderFactory> it = customContentSignerBuilderProviderFactories.Iterator(); it.HasNext(); ) {
			IPgpContentSignerBuilderProviderFactory sigFac = it.Next();
			PgpContentSignerBuilderProvider sigProv;
			try {
				sigProv = sigFac.GetPGPContentSignerBuilderProvider(signingKey, passphraseProvider, parameters.SignatureHashAlgorithmId);
				if (sigProv == null) {
					// no matching card found
					continue;
				}
			}
			catch (PgpException e) {
				// No matching card found
				continue;
			}
			IPgpContentSignerBuilder contentSignerBuilder;
			try {
				contentSignerBuilder = sigProv.Get(publicKey);
			}
			catch (System.ArgumentException e) {
				// Mismatched key
				continue;
			}
			PgpSignatureGenerator sigGen = new PgpSignatureGenerator(contentSignerBuilder, publicKey);
			sigGen.Init(parameters.SignatureType, null);
			return Utils.ApplyDefaultSubpackets(publicKey, parameters, parameters.SignatureCreationTime, operation, sigGen);
		}
		throw new PgpException("Cannot initialize signature generator for external key " + signingKey.KeyIdentifier);
	}

	protected abstract int GetPreferredHashAlgorithm(OpenPgpCertificate.OpenPgpComponentKey key);
}
