namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using Features = Org.BouncyCastle.Bcpg.Sig.Features;
using IAeadAlgorithmTags = Org.BouncyCastle.Bcpg.IAeadAlgorithmTags;
using ICompressionAlgorithmTags = Org.BouncyCastle.Bcpg.ICompressionAlgorithmTags;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IPgpContentSignerBuilderProviderFactory = Org.BouncyCastle.Bcpg.OpenPgp.Api.Operator.IPgpContentSignerBuilderProviderFactory;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using KeyFlags = Org.BouncyCastle.Bcpg.Sig.KeyFlags;
using PgpSignatureSubpacketGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureSubpacketGenerator;
using PreferredAeadCiphersuites = Org.BouncyCastle.Bcpg.Sig.PreferredAeadCiphersuites;
using PreferredAlgorithms = Org.BouncyCastle.Bcpg.Sig.PreferredAlgorithms;

public abstract partial class AbstractOpenPgpKeySignatureGenerator<T> : AbstractOpenPgpSignatureGenerator where T : AbstractOpenPgpKeySignatureGenerator<T> {
	public AbstractOpenPgpKeySignatureGenerator(OpenPgpImplementation implementation, IOpenPgpPolicy policy) : base(implementation, policy) {
		Init_();
	}

	/// <summary>
	/// Return the first of the key's hash algorithm preferences the policy accepts for a certification made now,
	/// or the policy's default if the key states none that is acceptable.
	/// </summary>
	protected override int GetPreferredHashAlgorithm(OpenPgpCertificate.OpenPgpComponentKey key) {
		PreferredAlgorithms hashPreferences = key.HashAlgorithmPreferences;
		if (hashPreferences != null) {
			int[] prefs = hashPreferences.Preferences;
			Date now = new Date();
			for (int i = 0; i < prefs.Length; i++) {
				if (policy.IsAcceptableCertificationSignatureHashAlgorithm(prefs[i], now)) {
					return prefs[i];
				}
			}
		}
		return policy.DefaultCertificationSignatureHashAlgorithm;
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

	internal sealed class ISignatureSubpacketsFunction_1 : ISignatureSubpacketsFunction {
		internal ISignatureSubpacketsFunction_1(AbstractOpenPgpKeySignatureGenerator<T> outer_) {
			this.outer_ = outer_;
		}

		public PgpSignatureSubpacketGenerator Apply(PgpSignatureSubpacketGenerator subpackets) {
			subpackets.RemovePacketsOfType(ISignatureSubpacketTags.PreferredAeadAlgorithms);
			subpackets.SetPreferredAEADCiphersuites(PreferredAeadCiphersuites.DoBuilder(false).AddCombination(ISymmetricKeyAlgorithmTags.Aes256, IAeadAlgorithmTags.Ocb).AddCombination(ISymmetricKeyAlgorithmTags.Aes192, IAeadAlgorithmTags.Ocb).AddCombination(ISymmetricKeyAlgorithmTags.Aes128, IAeadAlgorithmTags.Ocb));
			return subpackets;
		}

		internal readonly AbstractOpenPgpKeySignatureGenerator<T> outer_;
	}

	/// <summary>
	/// Standard AEAD encryption preferences (SEIPDv2).
	/// By default, only announce support for OCB + AES.
	/// </summary>
	protected ISignatureSubpacketsFunction defaultAeadAlgorithmPreferences;

	internal sealed class ISignatureSubpacketsFunction_2 : ISignatureSubpacketsFunction {
		internal ISignatureSubpacketsFunction_2(AbstractOpenPgpKeySignatureGenerator<T> outer_) {
			this.outer_ = outer_;
		}

		public PgpSignatureSubpacketGenerator Apply(PgpSignatureSubpacketGenerator subpackets) {
			subpackets.RemovePacketsOfType(ISignatureSubpacketTags.PreferredSymAlgs);
			subpackets.SetPreferredSymmetricAlgorithms(false, new int[] { ISymmetricKeyAlgorithmTags.Aes256, ISymmetricKeyAlgorithmTags.Aes192, ISymmetricKeyAlgorithmTags.Aes128 });
			return subpackets;
		}

		internal readonly AbstractOpenPgpKeySignatureGenerator<T> outer_;
	}

	/// <summary>
	/// Standard symmetric-key encryption preferences (SEIPDv1).
	/// By default, announce support for AES.
	/// </summary>
	protected ISignatureSubpacketsFunction defaultSymmetricKeyPreferences;

	internal sealed class ISignatureSubpacketsFunction_3 : ISignatureSubpacketsFunction {
		internal ISignatureSubpacketsFunction_3(AbstractOpenPgpKeySignatureGenerator<T> outer_) {
			this.outer_ = outer_;
		}

		public PgpSignatureSubpacketGenerator Apply(PgpSignatureSubpacketGenerator subpackets) {
			subpackets.RemovePacketsOfType(ISignatureSubpacketTags.PreferredHashAlgs);
			subpackets.SetPreferredHashAlgorithms(false, new int[] { IHashAlgorithmTags.Sha3_512, IHashAlgorithmTags.Sha3_256, IHashAlgorithmTags.Sha512, IHashAlgorithmTags.Sha384, IHashAlgorithmTags.Sha256 });
			return subpackets;
		}

		internal readonly AbstractOpenPgpKeySignatureGenerator<T> outer_;
	}

	/// <summary>
	/// Standard signature hash algorithm preferences.
	/// By default, only announce SHA3 and SHA2 algorithms.
	/// </summary>
	protected ISignatureSubpacketsFunction defaultHashAlgorithmPreferences;

	internal sealed class ISignatureSubpacketsFunction_4 : ISignatureSubpacketsFunction {
		internal ISignatureSubpacketsFunction_4(AbstractOpenPgpKeySignatureGenerator<T> outer_) {
			this.outer_ = outer_;
		}

		public PgpSignatureSubpacketGenerator Apply(PgpSignatureSubpacketGenerator subpackets) {
			subpackets.RemovePacketsOfType(ISignatureSubpacketTags.PreferredCompAlgs);
			subpackets.SetPreferredCompressionAlgorithms(false, new int[] { ICompressionAlgorithmTags.Uncompressed, ICompressionAlgorithmTags.Zip, ICompressionAlgorithmTags.Zlib, ICompressionAlgorithmTags.Bzip2 });
			return subpackets;
		}

		internal readonly AbstractOpenPgpKeySignatureGenerator<T> outer_;
	}

	/// <summary>
	/// Standard compression algorithm preferences.
	/// By default, announce support for all known algorithms.
	/// </summary>
	protected ISignatureSubpacketsFunction defaultCompressionAlgorithmPreferences;

	internal sealed class ISignatureSubpacketsFunction_5 : ISignatureSubpacketsFunction {
		internal ISignatureSubpacketsFunction_5(AbstractOpenPgpKeySignatureGenerator<T> outer_) {
			this.outer_ = outer_;
		}

		public PgpSignatureSubpacketGenerator Apply(PgpSignatureSubpacketGenerator subpackets) {
			subpackets.RemovePacketsOfType(ISignatureSubpacketTags.Features);
			subpackets.SetFeature(false, unchecked((byte)((sbyte)Features.FeatureModificationDetection | (sbyte)Features.FeatureSeipdV2)));
			return subpackets;
		}

		internal readonly AbstractOpenPgpKeySignatureGenerator<T> outer_;
	}

	/// <summary>
	/// Standard features to announce.
	/// By default, announce SEIPDv1 (modification detection) and SEIPDv2.
	/// </summary>
	protected ISignatureSubpacketsFunction defaultFeatures;

	internal sealed class ISignatureSubpacketsFunction_6 : ISignatureSubpacketsFunction {
		internal ISignatureSubpacketsFunction_6(AbstractOpenPgpKeySignatureGenerator<T> outer_) {
			this.outer_ = outer_;
		}

		public PgpSignatureSubpacketGenerator Apply(PgpSignatureSubpacketGenerator subpackets) {
			subpackets.RemovePacketsOfType(ISignatureSubpacketTags.KeyFlags);
			subpackets.SetKeyFlags(true, KeyFlags.SignData);
			return subpackets;
		}

		internal readonly AbstractOpenPgpKeySignatureGenerator<T> outer_;
	}

	/// <summary>
	/// Standard signature subpackets for signing subkey's binding signatures.
	/// Sets the keyflag subpacket to SIGN_DATA.
	/// </summary>
	protected ISignatureSubpacketsFunction signingSubkeySubpackets;

	internal sealed class ISignatureSubpacketsFunction_7 : ISignatureSubpacketsFunction {
		internal ISignatureSubpacketsFunction_7(AbstractOpenPgpKeySignatureGenerator<T> outer_) {
			this.outer_ = outer_;
		}

		public PgpSignatureSubpacketGenerator Apply(PgpSignatureSubpacketGenerator subpackets) {
			subpackets.RemovePacketsOfType(ISignatureSubpacketTags.KeyFlags);
			subpackets.SetKeyFlags(true, KeyFlags.EncryptStorage | KeyFlags.EncryptComms);
			return subpackets;
		}

		internal readonly AbstractOpenPgpKeySignatureGenerator<T> outer_;
	}

	/// <summary>
	/// Standard signature subpackets for encryption subkey's binding signatures.
	/// Sets the keyflag subpacket to ENCRYPT_STORAGE|ENCRYPT_COMMS.
	/// </summary>
	protected ISignatureSubpacketsFunction encryptionSubkeySubpackets;

	internal sealed class ISignatureSubpacketsFunction_8 : ISignatureSubpacketsFunction {
		internal ISignatureSubpacketsFunction_8(AbstractOpenPgpKeySignatureGenerator<T> outer_) {
			this.outer_ = outer_;
		}

		public PgpSignatureSubpacketGenerator Apply(PgpSignatureSubpacketGenerator subpackets) {
			subpackets = outer_.defaultFeatures.Apply(subpackets);
			subpackets = outer_.defaultHashAlgorithmPreferences.Apply(subpackets);
			subpackets = outer_.defaultCompressionAlgorithmPreferences.Apply(subpackets);
			subpackets = outer_.defaultSymmetricKeyPreferences.Apply(subpackets);
			subpackets = outer_.defaultAeadAlgorithmPreferences.Apply(subpackets);
			return subpackets;
		}

		internal readonly AbstractOpenPgpKeySignatureGenerator<T> outer_;
	}

	/// <summary>
	/// Standard signature subpackets for the direct-key signature.
	/// Sets default features, hash-, compression-, symmetric-key-, and AEAD algorithm preferences.
	/// </summary>
	protected ISignatureSubpacketsFunction directKeySignatureSubpackets;

	public virtual void SetDefaultAeadAlgorithmPreferences(ISignatureSubpacketsFunction aeadAlgorithmPreferences) {
		this.defaultAeadAlgorithmPreferences = aeadAlgorithmPreferences;
	}

	public virtual void SetDefaultSymmetricKeyPreferences(ISignatureSubpacketsFunction symmetricKeyPreferences) {
		this.defaultSymmetricKeyPreferences = symmetricKeyPreferences;
	}

	public virtual void SetDefaultHashAlgorithmPreferences(ISignatureSubpacketsFunction hashAlgorithmPreferences) {
		this.defaultHashAlgorithmPreferences = hashAlgorithmPreferences;
	}

	public virtual void SetDefaultCompressionAlgorithmPreferences(ISignatureSubpacketsFunction compressionAlgorithmPreferences) {
		this.defaultCompressionAlgorithmPreferences = compressionAlgorithmPreferences;
	}

	public virtual void SetDirectKeySignatureSubpackets(ISignatureSubpacketsFunction directKeySignatureSubpackets) {
		this.directKeySignatureSubpackets = directKeySignatureSubpackets;
	}

	public virtual void SetDefaultFeatures(ISignatureSubpacketsFunction features) {
		this.defaultFeatures = features;
	}

	public virtual void SetSigningSubkeySubpackets(ISignatureSubpacketsFunction signingSubkeySubpackets) {
		this.signingSubkeySubpackets = signingSubkeySubpackets;
	}

	public virtual void SetEncryptionSubkeySubpackets(ISignatureSubpacketsFunction encryptionSubkeySubpackets) {
		this.encryptionSubkeySubpackets = encryptionSubkeySubpackets;
	}

	private void Init_() {
		defaultAeadAlgorithmPreferences = new ISignatureSubpacketsFunction_1(this);
		defaultSymmetricKeyPreferences = new ISignatureSubpacketsFunction_2(this);
		defaultHashAlgorithmPreferences = new ISignatureSubpacketsFunction_3(this);
		defaultCompressionAlgorithmPreferences = new ISignatureSubpacketsFunction_4(this);
		defaultFeatures = new ISignatureSubpacketsFunction_5(this);
		signingSubkeySubpackets = new ISignatureSubpacketsFunction_6(this);
		encryptionSubkeySubpackets = new ISignatureSubpacketsFunction_7(this);
		directKeySignatureSubpackets = new ISignatureSubpacketsFunction_8(this);
	}
}
