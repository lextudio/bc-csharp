namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using Features = Org.BouncyCastle.Bcpg.Sig.Features;
using IAeadAlgorithmTags = Org.BouncyCastle.Bcpg.IAeadAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using PreferredAeadCiphersuites = Org.BouncyCastle.Bcpg.Sig.PreferredAeadCiphersuites;
using PreferredAlgorithms = Org.BouncyCastle.Bcpg.Sig.PreferredAlgorithms;
using PublicKeyUtils = Org.BouncyCastle.Bcpg.PublicKeyUtils;

public abstract partial class OpenPgpEncryptionNegotiator {
	/// <summary>Negotiate encryption mode and algorithms.</summary>
	/// <param name="configuration">message generator configuration</param>
	/// <returns>negotiated encryption mode and algorithms</returns>
	public abstract MessageEncryptionMechanism NegotiateEncryption(OpenPgpMessageGenerator configuration);

	internal static PreferredAeadCiphersuites NegotiateAEADCiphersuite(List<OpenPgpCertificate> certificates, IOpenPgpPolicy policy) {
		return new PreferredAeadCiphersuites(false, new PreferredAeadCiphersuites.Combination[] { BestAEADCiphersuiteByWeight(certificates, policy) });
	}

	/// <summary>
	/// Return true, if all recipient <see cref="OpenPgpCertificate">certificates</see> contain at least one subkey that supports
	/// <see cref="Features.FeatureSeipdV2"/>.
	/// </summary>
	/// <param name="certificates">certificates</param>
	/// <returns>true if all certificates support the feature, false otherwise</returns>
	internal static bool AllRecipientsSupportSeipd2(List<OpenPgpCertificate> certificates) {
		return AllRecipientsSupportEncryptionFeature(certificates, Features.FeatureSeipdV2);
	}

	internal static bool AllRecipientsSupportLibrePGPOED(List<OpenPgpCertificate> certificates) {
		return AllRecipientsSupportEncryptionFeature(certificates, Features.FeatureAeadEncryptedData);
	}

	internal static bool AllRecipientsSupportEncryptionFeature(List<OpenPgpCertificate> certificates, byte feature) {
		for (Iterator<object> it = certificates.Iterator(); it.HasNext(); ) {
			List<OpenPgpCertificate.OpenPgpComponentKey> encryptionKeys = ((OpenPgpCertificate)it.Next()).EncryptionKeys;
			if (encryptionKeys.IsEmpty()) {
				continue;
			}
			bool recipientHasSupport = false;
			for (Iterator<object> ckIt = encryptionKeys.Iterator(); ckIt.HasNext(); ) {
				Features features = ((OpenPgpCertificate.OpenPgpComponentKey)ckIt.Next()).Features;
				if (features != null && features.SupportsFeature(feature)) {
					recipientHasSupport = true;
					break;
				}
			}
			if (!recipientHasSupport) {
				return false;
			}
		}
		return true;
	}

	internal sealed class IKeyProcessor_1 : OpenPgpEncryptionNegotiator.IKeyProcessor<PreferredAeadCiphersuites, PreferredAeadCiphersuites.Combination> {
		internal IKeyProcessor_1() {
		}

		public bool ProcessKey(OpenPgpCertificate.OpenPgpComponentKey key, Map<OpenPgpCertificate.OpenPgpComponentKey, PreferredAeadCiphersuites> capableKeys) {
			Features features = key.Features;
			if (features != null && features.SupportsSeipdV2()) {
				PreferredAeadCiphersuites prefs = key.AEADCipherSuitePreferences;
				if (prefs != null) {
					capableKeys.Put(key, prefs);
					return true;
				}
			}
			return false;
		}

		public List<PreferredAeadCiphersuites.Combination> GetAlgorithms(PreferredAeadCiphersuites prefs, IOpenPgpPolicy policy, bool certificateHasPQCKey) {
			// Weigh the preferences descending by index: w(p_i) = 1/(i+1)
			// This way, combinations with a smaller index have a higher weight than combinations with larger index.
			// Additionally, we divide this weight by the number of capable subkeys per cert in order to
			//  prevent a certificate with many capable subkeys from outvoting other certificates
			List<PreferredAeadCiphersuites.Combination> result = new ArrayList<PreferredAeadCiphersuites.Combination>();
			bool hasAES256OCB = false;
			foreach (PreferredAeadCiphersuites.Combination c in prefs.Algorithms) {
				if (c.SymmetricAlgorithm != ISymmetricKeyAlgorithmTags.Null && policy.IsAcceptableSymmetricKeyAlgorithm(c.SymmetricAlgorithm)) {
					result.Add(c);
					hasAES256OCB |= c.SymmetricAlgorithm == ISymmetricKeyAlgorithmTags.Aes256 && c.AeadAlgorithm == IAeadAlgorithmTags.Ocb;
				}
			}
			if (certificateHasPQCKey && !hasAES256OCB && policy.IsAcceptableSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.Aes256)) {
				// RFC 9980 sec. 7.1: AES-256 with OCB is implicitly at the end of the list of a
				// certificate that contains a PQ(/T) key
				result.Add(new PreferredAeadCiphersuites.Combination(ISymmetricKeyAlgorithmTags.Aes256, IAeadAlgorithmTags.Ocb));
			}
			return result;
		}
	}

	public static PreferredAeadCiphersuites.Combination BestAEADCiphersuiteByWeight(Collection<OpenPgpCertificate> certificates, IOpenPgpPolicy policy) {
		return ProcessCertificates<PreferredAeadCiphersuites, PreferredAeadCiphersuites.Combination>(certificates, policy, new IKeyProcessor_1(), PreferredAeadCiphersuites.DEFAULT().Algorithms[0]);
	}

	internal sealed class IKeyProcessor_2 : OpenPgpEncryptionNegotiator.IKeyProcessor<PreferredAlgorithms, int?> {
		internal IKeyProcessor_2() {
		}

		public bool ProcessKey(OpenPgpCertificate.OpenPgpComponentKey key, Map<OpenPgpCertificate.OpenPgpComponentKey, PreferredAlgorithms> capableKeys) {
			Features features = key.Features;
			if (features != null && features.SupportsModificationDetection) {
				PreferredAlgorithms prefs = key.SymmetricCipherPreferences;
				if (prefs != null) {
					capableKeys.Put(key, prefs);
					return true;
				}
			}
			return false;
		}

		public List<int?> GetAlgorithms(PreferredAlgorithms preferences, IOpenPgpPolicy policy, bool certificateHasPQCKey) {
			// Weigh the preferences descending by index: w(p_i) = 1/(i+1)
			// This way, combinations with a smaller index have a higher weight than combinations with larger index.
			// Additionally, we divide this weight by the number of capable subkeys per cert in order to
			//  prevent a certificate with many capable subkeys from outvoting other certificates
			List<int?> result = new ArrayList<int?>();
			int[] prefs = preferences.Preferences;
			for (int i = 0; i < prefs.Length; i++) {
				int alg = prefs[i];
				if (alg != ISymmetricKeyAlgorithmTags.Null && policy.IsAcceptableSymmetricKeyAlgorithm(alg)) {
					result.Add(alg);
				}
			}
			if (certificateHasPQCKey && !result.Contains(ISymmetricKeyAlgorithmTags.Aes256) && policy.IsAcceptableSymmetricKeyAlgorithm(ISymmetricKeyAlgorithmTags.Aes256)) {
				// RFC 9980 sec. 7.1: AES-256 is implicitly at the end of the list of a certificate
				// that contains a PQ(/T) key
				result.Add(ISymmetricKeyAlgorithmTags.Aes256);
			}
			return result;
		}
	}

	internal static int BestSymmetricKeyAlgorithmByWeight(Collection<OpenPgpCertificate> certificates, IOpenPgpPolicy policy) {
		return ProcessCertificates<PreferredAlgorithms, int?>(certificates, policy, new IKeyProcessor_2(), ISymmetricKeyAlgorithmTags.Aes128).Value;
	}

	internal sealed class IKeyProcessor_3 : OpenPgpEncryptionNegotiator.IKeyProcessor<PreferredAlgorithms, int?> {
		internal IKeyProcessor_3() {
		}

		public bool ProcessKey(OpenPgpCertificate.OpenPgpComponentKey key, Map<OpenPgpCertificate.OpenPgpComponentKey, PreferredAlgorithms> capableKeys) {
			// Only consider encryption keys capable of OED
			Features features = key.Features;
			if (features != null && features.SupportsFeature(Features.FeatureAeadEncryptedData)) {
				PreferredAlgorithms prefs = key.SymmetricCipherPreferences;
				if (prefs != null) {
					capableKeys.Put(key, prefs);
					return true;
				}
			}
			return false;
		}

		public List<int?> GetAlgorithms(PreferredAlgorithms preferences, IOpenPgpPolicy policy, bool certificateHasPQCKey) {
			// Count the keys symmetric key preferences (that can be used with OED) and update the weight map
			List<int?> result = new ArrayList<int?>();
			int[] prefs = preferences.Preferences;
			for (int i = 0; i < prefs.Length; i++) {
				int alg = prefs[i];
				if (IsOEDCompatible(alg) && policy.IsAcceptableSymmetricKeyAlgorithm(alg)) {
					result.Add(alg);
				}
			}
			return result;
		}

		internal bool IsOEDCompatible(int alg) {
			switch (alg) {
			case ISymmetricKeyAlgorithmTags.Aes128:
			case ISymmetricKeyAlgorithmTags.Aes192:
			case ISymmetricKeyAlgorithmTags.Aes256:
			case ISymmetricKeyAlgorithmTags.Camellia128:
			case ISymmetricKeyAlgorithmTags.Camellia192:
			case ISymmetricKeyAlgorithmTags.Camellia256:
				return true;
			default:
				return false;
			}
		}
	}

	internal static int BestOEDEncryptionModeByWeight(Collection<OpenPgpCertificate> certificates, IOpenPgpPolicy policy) {
		return ProcessCertificates<PreferredAlgorithms, int?>(certificates, policy, new IKeyProcessor_3(), ISymmetricKeyAlgorithmTags.Aes128).Value;
	}

	internal partial interface IKeyProcessor<T, R> {
		/// <summary>Process a certificate's encryption key and return true to include it</summary>
		bool ProcessKey(OpenPgpCertificate.OpenPgpComponentKey key, Map<OpenPgpCertificate.OpenPgpComponentKey, T> capableKeys);

		/// <summary>
		/// Process preferences and return algorithms to consider. certificateHasPQCKey is true if the
		/// certificate the preferences belong to contains an RFC 9980 PQ(/T) key, which makes AES-256 an
		/// implicit preference (RFC 9980 sec. 7.1).
		/// </summary>
		List<R> GetAlgorithms(T preferences, IOpenPgpPolicy policy, bool certificateHasPQCKey);
	}

	/// <summary>Return true if the certificate contains a key using one of the RFC 9980 PQ(/T) algorithms.</summary>
	internal static bool ContainsPQCKey(OpenPgpCertificate certificate) {
		for (Iterator<OpenPgpCertificate.OpenPgpComponentKey> it = certificate.Keys.Iterator(); it.HasNext(); ) {
			if (PublicKeyUtils.IsPQCAlgorithm(it.Next().Algorithm)) {
				return true;
			}
		}
		return false;
	}

	private static R ProcessCertificates<T, R>(Collection<OpenPgpCertificate> certificates, IOpenPgpPolicy policy, OpenPgpEncryptionNegotiator.IKeyProcessor<T, R> keyProcessor, R defaultResult) {
		Map<R, float?> weights = new HashMap<R, float?>();
		// Go through all certificate's capable subkeys
		for (Iterator<OpenPgpCertificate> it = certificates.Iterator(); it.HasNext(); ) {
			OpenPgpCertificate certificate = it.Next();
			List<OpenPgpCertificate.OpenPgpComponentKey> encryptionKeys = certificate.EncryptionKeys;
			if (encryptionKeys.IsEmpty()) {
				continue;
			}
			bool certificateHasPQCKey = ContainsPQCKey(certificate);
			// Only consider encryption keys capable of SEIPDv1/OED
			Map<OpenPgpCertificate.OpenPgpComponentKey, T> capableKeys = new HashMap<OpenPgpCertificate.OpenPgpComponentKey, T>();
			for (Iterator<OpenPgpCertificate.OpenPgpComponentKey> ckIt = encryptionKeys.Iterator(); ckIt.HasNext(); ) {
				keyProcessor.ProcessKey(ckIt.Next(), capableKeys);
			}
			// Count the keys [AEAD preferences | symmetric key preferences (that can be used with OED)]
			// and update the weight map
			for (Iterator<OpenPgpCertificate.OpenPgpComponentKey> ckIt = capableKeys.KeySet().Iterator(); ckIt.HasNext(); ) {
				T prefs = capableKeys.Get(ckIt.Next());
				List<R> algorithms = keyProcessor.GetAlgorithms(prefs, policy, certificateHasPQCKey);
				for (int i = 0; i < algorithms.Size(); i++) {
					R c = algorithms.Get(i);
					float current = weights.ContainsKey(c) ? weights.Get(c).Value : 0;
					weights.Put(c, current + (1f / (i + 1)) / capableKeys.Size());
				}
			}
		}
		R maxKey = defaultResult;
		float maxWeight = -1;
		// Select the entry with the highest weight
		for (Iterator<Map.Entry<R, float?>> it = weights.EntrySet().Iterator(); it.HasNext(); ) {
			Map.Entry<R, float?> entry = it.Next();
			if (entry.GetValue().Value > maxWeight) {
				maxWeight = entry.GetValue().Value;
				maxKey = entry.GetKey();
			}
		}
		return maxKey;
	}
}
