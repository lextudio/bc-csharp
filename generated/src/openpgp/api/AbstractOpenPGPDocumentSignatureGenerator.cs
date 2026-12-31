namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using IPgpContentSignerBuilderProviderFactory = Org.BouncyCastle.Bcpg.OpenPgp.Api.Operator.IPgpContentSignerBuilderProviderFactory;
using InvalidSigningKeyException = Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception.InvalidSigningKeyException;
using PgpSignatureGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureGenerator;
using PreferredAlgorithms = Org.BouncyCastle.Bcpg.Sig.PreferredAlgorithms;

public partial class AbstractOpenPgpDocumentSignatureGenerator<T> : AbstractOpenPgpSignatureGenerator where T : AbstractOpenPgpDocumentSignatureGenerator<T> {
	// Below lists all use the same indexing
	protected readonly List<PgpSignatureGenerator> signatureGenerators = new ArrayList<PgpSignatureGenerator>();

	protected readonly List<OpenPgpKey.OpenPgpSecretKey> signingKeys = new ArrayList<OpenPgpKey.OpenPgpSecretKey>();

	protected readonly List<SignatureParameters.ICallback> signatureCallbacks = new ArrayList<SignatureParameters.ICallback>();

	protected readonly List<IKeyPassphraseProvider> signingKeyPassphraseProviders = new ArrayList<IKeyPassphraseProvider>();

	protected readonly IKeyPassphraseProvider.DefaultKeyPassphraseProvider defaultKeyPassphraseProvider = new IKeyPassphraseProvider.DefaultKeyPassphraseProvider();

	internal sealed class ISubkeySelector_1 : ISubkeySelector {
		internal ISubkeySelector_1(AbstractOpenPgpDocumentSignatureGenerator<T> outer_) {
			this.outer_ = outer_;
		}

		public List<OpenPgpCertificate.OpenPgpComponentKey> Select(OpenPgpCertificate certificate, IOpenPgpPolicy policy) {
			List<OpenPgpCertificate.OpenPgpComponentKey> result = new ArrayList<OpenPgpCertificate.OpenPgpComponentKey>();
			for (Iterator<OpenPgpCertificate.OpenPgpComponentKey> it = certificate.SigningKeys.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpComponentKey key = it.Next();
				if (policy.IsAcceptablePublicKey(key.PGPPublicKey)) {
					result.Add(key);
				}
			}
			return result;
		}

		internal readonly AbstractOpenPgpDocumentSignatureGenerator<T> outer_;
	}

	protected ISubkeySelector signingKeySelector;

	public AbstractOpenPgpDocumentSignatureGenerator(OpenPgpImplementation implementation, IOpenPgpPolicy policy) : base(implementation, policy) {
		Init_();
	}

	/// <summary>
	/// Replace the default signing key selector with a custom implementation.
	/// The signing key selector is responsible for selecting one or more signing subkeys from a signing key.
	/// </summary>
	/// <param name="signingKeySelector">selector for signing (sub-)keys</param>
	/// <returns>this</returns>
	public virtual T SetSigningKeySelector(ISubkeySelector signingKeySelector) {
		if (signingKeySelector == null) {
			throw new System.ArgumentNullException();
		}
		this.signingKeySelector = signingKeySelector;
		return (T)(object)this;
	}

	/// <summary>Add a passphrase for unlocking signing keys to the set of available passphrases.</summary>
	/// <param name="passphrase">passphrase</param>
	/// <returns>this</returns>
	public virtual T AddKeyPassphrase(char[] passphrase) {
		defaultKeyPassphraseProvider.AddPassphrase(passphrase);
		return (T)(object)this;
	}

	/// <summary>
	/// Add a custom <see cref="IPgpContentSignerBuilderProviderFactory"/> for external key signing.
	/// This is useful to allow e.g. signing with keys stored on hardware tokens or smart cards.
	/// </summary>
	/// <param name="factory">custom factory</param>
	/// <returns>this</returns>
	public virtual T AddCustomPGPContentSignerBuilderProviderFactory(IPgpContentSignerBuilderProviderFactory factory) {
		DoAddCustomPGPContentSignerBuilderProviderFactory(factory);
		return (T)(object)this;
	}

	/// <summary>
	/// Add an <see cref="OpenPgpKey"/> for message signing.
	/// The <see cref="AbstractOpenPgpDocumentSignatureGenerator{T}.signingKeySelector"/> is responsible for selecting one or more subkeys of the key to sign with.
	/// If no (sub-)key in the signing key is capable of creating signatures, or if the key is expired or revoked,
	/// this method will throw an <see cref="InvalidSigningKeyException"/>.
	/// </summary>
	/// <param name="key">OpenPGP key</param>
	/// <returns>this</returns>
	/// <exception cref="InvalidSigningKeyException">if the key is not capable of signing</exception>
	public virtual T AddSigningKey(OpenPgpKey key) {
		return AddSigningKey(key, defaultKeyPassphraseProvider);
	}

	/// <summary>
	/// Add an <see cref="OpenPgpKey"/> for message signing, using the provided <see cref="IKeyPassphraseProvider"/> to
	/// unlock protected subkeys.
	/// The <see cref="AbstractOpenPgpDocumentSignatureGenerator{T}.signingKeySelector"/> is responsible for selecting one or more subkeys of the key to sign with.
	/// If no (sub-)key in the signing key is capable of creating signatures, or if the key is expired or revoked,
	/// this method will throw an <see cref="InvalidSigningKeyException"/>.
	/// </summary>
	/// <param name="key">OpenPGP key</param>
	/// <param name="passphraseProvider">provides the passphrase to unlock the signing key</param>
	/// <returns>this</returns>
	/// <exception cref="InvalidSigningKeyException">if the OpenPGP key does not contain a usable signing subkey</exception>
	public virtual T AddSigningKey(OpenPgpKey key, IKeyPassphraseProvider passphraseProvider) {
		return AddSigningKey(key, passphraseProvider, null);
	}

	/// <summary>
	/// Add an <see cref="OpenPgpKey"/> for message signing, using the <see cref="SignatureParameters.ICallback"/> to
	/// allow modification of the signature contents.
	/// The <see cref="AbstractOpenPgpDocumentSignatureGenerator{T}.signingKeySelector"/> is responsible for selecting one or more subkeys of the key to sign with.
	/// If no (sub-)key in the signing key is capable of creating signatures, or if the key is expired or revoked,
	/// this method will throw an <see cref="InvalidSigningKeyException"/>.
	/// </summary>
	/// <param name="key">OpenPGP key</param>
	/// <param name="signatureCallback">optional callback to modify the signature contents with</param>
	/// <returns>this</returns>
	/// <exception cref="InvalidSigningKeyException">if the OpenPGP key does not contain a usable signing subkey</exception>
	public virtual T AddSigningKey(OpenPgpKey key, SignatureParameters.ICallback signatureCallback) {
		return AddSigningKey(key, defaultKeyPassphraseProvider, signatureCallback);
	}

	/// <summary>
	/// Add an <see cref="OpenPgpKey"/> for message signing, using the given <see cref="IKeyPassphraseProvider"/>
	/// for unlocking protected subkeys and using the <see cref="SignatureParameters.ICallback"/> to allow
	/// modification of the signature contents.
	/// The <see cref="AbstractOpenPgpDocumentSignatureGenerator{T}.signingKeySelector"/> is responsible for selecting one or more subkeys of the key to sign with.
	/// If no (sub-)key in the signing key is capable of creating signatures, or if the key is expired or revoked,
	/// this method will throw an <see cref="InvalidSigningKeyException"/>.
	/// </summary>
	/// <param name="key">OpenPGP key</param>
	/// <param name="passphraseProvider">key passphrase provider</param>
	/// <param name="signatureCallback">optional callback to modify the signature contents with</param>
	/// <returns>this</returns>
	/// <exception cref="InvalidSigningKeyException">if the OpenPGP key does not contain a usable signing subkey</exception>
	public virtual T AddSigningKey(OpenPgpKey key, IKeyPassphraseProvider passphraseProvider, SignatureParameters.ICallback signatureCallback) {
		List<OpenPgpCertificate.OpenPgpComponentKey> signingSubkeys = signingKeySelector.Select(key, policy);
		if (signingSubkeys.IsEmpty()) {
			throw new InvalidSigningKeyException(key);
		}
		for (Iterator<object> it = signingSubkeys.Iterator(); it.HasNext(); ) {
			OpenPgpKey.OpenPgpSecretKey signingKey = key.GetSecretKey((OpenPgpCertificate.OpenPgpComponentKey)it.Next());
			AddSigningKey(signingKey, passphraseProvider, signatureCallback);
		}
		return (T)(object)this;
	}

	/// <summary>
	/// Add the given signing (sub-)key for message signing, using the optional passphrase to unlock the
	/// key in case its locked, and using the given <see cref="SignatureParameters.ICallback"/> to allow
	/// modification of the signature contents.
	/// </summary>
	/// <param name="signingKey">signing (sub-)key</param>
	/// <param name="passphrase">optional subkey passphrase</param>
	/// <param name="signatureCallback">optional callback to modify the signature contents</param>
	/// <returns>this</returns>
	/// <exception cref="InvalidSigningKeyException">if the subkey is not signing-capable</exception>
	public virtual T AddSigningKey(OpenPgpKey.OpenPgpSecretKey signingKey, char[] passphrase, SignatureParameters.ICallback signatureCallback) {
		return AddSigningKey(signingKey, defaultKeyPassphraseProvider.AddPassphrase(signingKey, passphrase), signatureCallback);
	}

	/// <summary>
	/// Add the given signing (sub-)key for message signing, using the passphrase provider to unlock the
	/// key in case its locked, and using the given <see cref="SignatureParameters.ICallback"/> to allow
	/// modification of the signature contents.
	/// </summary>
	/// <param name="signingKey">signing (sub-)key</param>
	/// <param name="passphraseProvider">passphrase provider for unlocking the subkey</param>
	/// <param name="signatureCallback">optional callback to modify the signature contents</param>
	/// <returns>this</returns>
	/// <exception cref="InvalidSigningKeyException">if the subkey is not signing-capable</exception>
	public virtual T AddSigningKey(OpenPgpKey.OpenPgpSecretKey signingKey, IKeyPassphraseProvider passphraseProvider, SignatureParameters.ICallback signatureCallback) {
		if (!signingKey.IsSigningKey()) {
			throw new InvalidSigningKeyException(signingKey);
		}
		signingKeys.Add(signingKey);
		signingKeyPassphraseProviders.Add(passphraseProvider);
		signatureCallbacks.Add(signatureCallback);
		return (T)(object)this;
	}

	protected override PgpSignatureGenerator InitSignatureGenerator(SignatureParameters parameters, OpenPgpKey.OpenPgpSecretKey signingKey, IKeyPassphraseProvider passphraseProvider) {
		if (parameters == null) {
			throw new System.InvalidOperationException("SignatureParameters Callback MUST NOT return null.");
		}
		if (!signingKey.IsSigningKey(parameters.SignatureCreationTime)) {
			throw new InvalidSigningKeyException(signingKey);
		}
		return base.InitSignatureGenerator(parameters, signingKey, passphraseProvider);
	}

	protected override int GetPreferredHashAlgorithm(OpenPgpCertificate.OpenPgpComponentKey key) {
		// Determine the Hash Algorithm to use by inspecting the signing key's hash algorithm preferences
		// TODO: Instead inspect the hash algorithm preferences of recipient certificates?
		PreferredAlgorithms hashPreferences = key.HashAlgorithmPreferences;
		if (hashPreferences != null) {
			int[] prefs = hashPreferences.Preferences;
			List<int?> acceptablePrefs = new ArrayList<int?>();
			for (int i = 0; i < prefs.Length; i++) {
				int algo = prefs[i];
				if (policy.IsAcceptableDocumentSignatureHashAlgorithm(algo, new Date())) {
					acceptablePrefs.Add(algo);
				}
			}
			if (!acceptablePrefs.IsEmpty()) {
				return acceptablePrefs.Get(0).Value;
			}
		}
		return policy.DefaultDocumentSignatureHashAlgorithm;
		//        PreferredAlgorithms hashPreferences = key.getHashAlgorithmPreferences();
		//        if (hashPreferences != null)
		//        {
		//            int[] pref = Arrays.stream(hashPreferences.getPreferences())
		//                .filter(new IntPredicate()
		//                { // Replace lambda with anonymous class for IntPredicate
		//                    @Override
		//                    public boolean test(int it)
		//                    {
		//                        return policy.isAcceptableDocumentSignatureHashAlgorithm(it, new Date());
		//                    }
		//                })
		//                .toArray();
		//            if (pref.length != 0)
		//            {
		//                return pref[0];
		//            }
		//        }
		//        return policy.getDefaultDocumentSignatureHashAlgorithm();
	}

	/// <summary>
	/// Set a callback that will be fired, if a passphrase for a protected signing key is missing.
	/// This can be used for example to implement interactive on-demand passphrase prompting.
	/// </summary>
	/// <param name="callback">passphrase provider</param>
	/// <returns>builder</returns>
	public virtual T SetMissingKeyPassphraseCallback(IKeyPassphraseProvider callback) {
		defaultKeyPassphraseProvider.SetMissingPassphraseCallback(callback);
		return (T)(object)this;
	}

	protected virtual void AddSignToGenerator() {
		for (int i = 0; i < signingKeys.Size(); i++) {
			OpenPgpKey.OpenPgpSecretKey signingKey = signingKeys.Get(i);
			IKeyPassphraseProvider keyPassphraseProvider = signingKeyPassphraseProviders.Get(i);
			SignatureParameters.ICallback signatureCallback = signatureCallbacks.Get(i);
			SignatureParameters parameters = Utils.ApplySignatureParameters(signatureCallback, SignatureParameters.DataSignature(policy).SetSignatureHashAlgorithm(GetPreferredHashAlgorithm(signingKey)));
			PgpSignatureGenerator sigGen = InitSignatureGenerator(parameters, signingKey, keyPassphraseProvider);
			signatureGenerators.Add(sigGen);
		}
	}

	private void Init_() {
		signingKeySelector = new ISubkeySelector_1(this);
	}
}
