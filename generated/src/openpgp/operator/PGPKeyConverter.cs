namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptlibObjectIdentifiers = Org.BouncyCastle.Asn1.Cryptlib.CryptlibObjectIdentifiers;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using IEdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.IEdECObjectIdentifiers;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using PrivateKeyInfo = Org.BouncyCastle.Asn1.Pkcs.PrivateKeyInfo;
using ISecObjectIdentifiers = Org.BouncyCastle.Asn1.Sec.ISecObjectIdentifiers;
using ITeleTrusTObjectIdentifiers = Org.BouncyCastle.Asn1.TeleTrust.ITeleTrusTObjectIdentifiers;

public abstract partial class PgpKeyConverter {
	protected PgpKeyConverter() {
	}

	/// <summary>
	/// Reference: <see href="https://www.rfc-editor.org/rfc/rfc9580.html">
	///     RFC9580 - OpenPGP</see>
	/// </summary>
	/// <remarks>
	/// <para>
	/// This class provides information about the recommended algorithms to use
	/// depending on the key version and curve type in OpenPGP keys.
	///
	/// </para><para>
	/// For OpenPGP keys using the specified curves, the following algorithms are recommended:
	///
	///   Recommended Algorithms for OpenPGP Keys
	///
	///     Curve
	///     Hash Algorithm
	///     Symmetric Algorithm
	///
	///     NIST P-256
	///     SHA2-256
	///     AES-128
	///
	///     NIST P-384
	///     SHA2-384
	///     AES-192
	///
	///     NIST P-521
	///     SHA2-512
	///     AES-256
	///
	///     brainpoolP256r1
	///     SHA2-256
	///     AES-128
	///
	///     brainpoolP384r1
	///     SHA2-384
	///     AES-192
	///
	///     brainpoolP512r1
	///     SHA2-512
	///     AES-256
	///
	///     Curve25519Legacy
	///     SHA2-256
	///     AES-128
	///
	///     Curve448Legacy (not in RFC Draft)
	///     SHA2-512
	///     AES-256
	///
	/// </para>
	/// </remarks>
	protected virtual PgpKdfParameters ImplGetKdfParameters(DerObjectIdentifier curveID, IPgpAlgorithmParameters algorithmParameters) {
		if (null == algorithmParameters) {
			if (curveID.Equals(ISecObjectIdentifiers.SecP256r1) || curveID.Equals(ITeleTrusTObjectIdentifiers.BrainpoolP256R1) || curveID.Equals(CryptlibObjectIdentifiers.curvey25519) || curveID.Equals(IEdECObjectIdentifiers.id_X25519) || curveID.Equals(ISecObjectIdentifiers.SecP256k1)) {
				return new PgpKdfParameters((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(IHashAlgorithmTags.Sha256), (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(ISymmetricKeyAlgorithmTags.Aes128));
			}
			else if (curveID.Equals(ISecObjectIdentifiers.SecP384r1) || curveID.Equals(ITeleTrusTObjectIdentifiers.BrainpoolP384R1)) {
				return new PgpKdfParameters((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(IHashAlgorithmTags.Sha384), (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(ISymmetricKeyAlgorithmTags.Aes192));
			}
			else if (curveID.Equals(ISecObjectIdentifiers.SecP521r1) || curveID.Equals(ITeleTrusTObjectIdentifiers.BrainpoolP512R1) || curveID.Equals(IEdECObjectIdentifiers.id_X448)) {
				return new PgpKdfParameters((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(IHashAlgorithmTags.Sha512), (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(ISymmetricKeyAlgorithmTags.Aes256));
			}
			else {
				throw new System.ArgumentException("unknown curve");
			}
		}
		return (PgpKdfParameters)algorithmParameters;
	}

	protected virtual PrivateKeyInfo GetPrivateKeyInfo(DerObjectIdentifier algorithm, int keySize, byte[] key) {
		return GetPrivateKeyInfo(algorithm, BigIntegers.AsUnsignedByteArray(keySize, new BigInteger(1, key)));
	}

	protected virtual PrivateKeyInfo GetPrivateKeyInfo(DerObjectIdentifier algorithm, byte[] key) {
		return new PrivateKeyInfo(new AlgorithmIdentifier(algorithm), new DerOctetString(key));
	}
}
