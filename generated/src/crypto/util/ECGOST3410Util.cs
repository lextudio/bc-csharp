namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using ICryptoProObjectIdentifiers = Org.BouncyCastle.Asn1.CryptoPro.ICryptoProObjectIdentifiers;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECGost3410Parameters = Org.BouncyCastle.Crypto.Parameters.ECGost3410Parameters;
using Gost3410PublicKeyAlgParameters = Org.BouncyCastle.Asn1.CryptoPro.Gost3410PublicKeyAlgParameters;
using IRosstandartObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Rosstandart.IRosstandartObjectIdentifiers;

/// <summary>
/// Shared logic for encoding ECGOST3410 keys, used by <see cref="SubjectPublicKeyInfoFactory"/> and
/// <see cref="PrivateKeyInfoFactory"/> so that the two stay in step.
/// </summary>
// TODO[ecgost] The JCE provider does not use this: the four key classes under
// org.bouncycastle.jcajce.provider.asymmetric.ecgost and .ecgost12 each carry their own encoder (taking the
// algorithm OID from the class and 256/512 from a bitLength() heuristic) and their own decoder. The
// consolidation notes on those classes point at delegating to the two factories here, so this class stays
// package-private for now; it need only become public if the provider ends up calling the rule directly.
internal partial class ECGost3410Util {
	/// <summary>
	/// Create the key AlgorithmIdentifier under which an ECGOST3410 key should be encoded (in a
	/// SubjectPublicKeyInfo or a PrivateKeyInfo).
	/// </summary>
	/// <remarks>
	/// <para>
	/// GOST R 34.10-2001 keys (RFC 4491, Section 2.3.2) carry a GOST R 34.11-94 digestParamSet, whereas
	/// GOST R 34.10-2012 keys (RFC 9215, Section 4.2) carry a GOST R 34.11-2012 digestParamSet or omit it.
	/// RFC 9215 also permits the legacy GOST R 34.10-2001 parameter sets to be used as the
	/// publicKeyParamSet of a GOST R 34.10-2012 key, so the digest parameter set (not the curve) is the
	/// discriminator between 2001 and 2012.</para><para>Throws <c>IllegalArgumentException</c> if the digest parameter set is not recognised.</para>
	/// </remarks>
	internal static AlgorithmIdentifier CreateAlgorithmIdentifier(ECGost3410Parameters parameters) {
		DerObjectIdentifier algOid = GetKeyAlgorithmOid(parameters);
		Gost3410PublicKeyAlgParameters algParams = new Gost3410PublicKeyAlgParameters(parameters.PublicKeyParamSet, parameters.DigestParamSet, parameters.EncryptionParamSet);
		return new AlgorithmIdentifier(algOid, algParams);
	}

	/// <summary>
	/// Determine the key algorithm OID (GOST R 34.10-2001, or GOST R 34.10-2012 with 256- or 512-bit
	/// keys) for an ECGOST3410 key. See <c>createAlgorithmIdentifier(ECGOST3410Parameters)</c> for
	/// the rules.
	/// </summary>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the digest parameter set is not recognised.</remarks>
	internal static DerObjectIdentifier GetKeyAlgorithmOid(ECGost3410Parameters parameters) {
		DerObjectIdentifier digestParamSet = parameters.DigestParamSet;
		if (digestParamSet == null || IRosstandartObjectIdentifiers.id_tc26_gost_3411_12_256.Equals(digestParamSet) || IRosstandartObjectIdentifiers.id_tc26_gost_3411_12_512.Equals(digestParamSet)) {
			return GetFieldElementEncodingLength(parameters) > 32 ? IRosstandartObjectIdentifiers.id_tc26_gost_3410_12_512 : IRosstandartObjectIdentifiers.id_tc26_gost_3410_12_256;
		}
		if (ICryptoProObjectIdentifiers.GostR3411x94CryptoProParamSet.Equals(digestParamSet) || ICryptoProObjectIdentifiers.GostR3411x94TestParamSet.Equals(digestParamSet)) {
			return ICryptoProObjectIdentifiers.GostR3410x2001;
		}
		throw new System.ArgumentException("unrecognised GOST R 34.11 digestParamSet: " + digestParamSet);
	}

	/// <summary>
	/// The size in octets of a field element (and so of each coordinate and of the private key) for the
	/// key's curve: 32 for the 256-bit parameter sets, 64 for the 512-bit ones.
	/// </summary>
	internal static int GetFieldElementEncodingLength(ECGost3410Parameters parameters) {
		return parameters.Curve.FieldElementEncodingLength;
	}
}
