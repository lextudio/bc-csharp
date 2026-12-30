namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptlibObjectIdentifiers = Org.BouncyCastle.Asn1.Cryptlib.CryptlibObjectIdentifiers;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using EdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.EdECObjectIdentifiers;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using PrivateKeyInfo = Org.BouncyCastle.Asn1.Pkcs.PrivateKeyInfo;
using SecObjectIdentifiers = Org.BouncyCastle.Asn1.Sec.SecObjectIdentifiers;
using TeleTrusTObjectIdentifiers = Org.BouncyCastle.Asn1.TeleTrust.TeleTrusTObjectIdentifiers;

public abstract partial class PgpKeyConverter {
	protected PgpKeyConverter() {
	}

	/*
	 * Reference: <a href="https://www.rfc-editor.org/rfc/rfc9580.html">
	 *     RFC9580 - OpenPGP</a>
	 * <p>
	 * This class provides information about the recommended algorithms to use
	 * depending on the key version and curve type in OpenPGP keys.
	 *
	 * <p>
	 * For OpenPGP keys using the specified curves, the following algorithms are recommended:
	 * <table border="1" cellpadding="5">
	 *   <caption>Recommended Algorithms for OpenPGP Keys</caption>
	 *   <tr>
	 *     <th>Curve</th>
	 *     <th>Hash Algorithm</th>
	 *     <th>Symmetric Algorithm</th>
	 *   </tr>
	 *   <tr>
	 *     <td>NIST P-256</td>
	 *     <td>SHA2-256</td>
	 *     <td>AES-128</td>
	 *   </tr>
	 *   <tr>
	 *     <td>NIST P-384</td>
	 *     <td>SHA2-384</td>
	 *     <td>AES-192</td>
	 *   </tr>
	 *   <tr>
	 *     <td>NIST P-521</td>
	 *     <td>SHA2-512</td>
	 *     <td>AES-256</td>
	 *   </tr>
	 *   <tr>
	 *     <td>brainpoolP256r1</td>
	 *     <td>SHA2-256</td>
	 *     <td>AES-128</td>
	 *   </tr>
	 *   <tr>
	 *     <td>brainpoolP384r1</td>
	 *     <td>SHA2-384</td>
	 *     <td>AES-192</td>
	 *   </tr>
	 *   <tr>
	 *     <td>brainpoolP512r1</td>
	 *     <td>SHA2-512</td>
	 *     <td>AES-256</td>
	 *   </tr>
	 *   <tr>
	 *     <td>Curve25519Legacy</td>
	 *     <td>SHA2-256</td>
	 *     <td>AES-128</td>
	 *   </tr>
	 *   <tr>
	 *     <td>Curve448Legacy (not in RFC Draft)</td>
	 *     <td>SHA2-512</td>
	 *     <td>AES-256</td>
	 *   </tr>
	 * </table>
	 */
	protected virtual PgpKdfParameters ImplGetKdfParameters(DerObjectIdentifier curveID, IPgpAlgorithmParameters algorithmParameters) {
		if (null == algorithmParameters) {
			if (curveID.Equals(SecObjectIdentifiers.SecP256r1) || curveID.Equals(TeleTrusTObjectIdentifiers.BrainpoolP256R1) || curveID.Equals(CryptlibObjectIdentifiers.curvey25519) || curveID.Equals(EdECObjectIdentifiers.id_X25519) || curveID.Equals(SecObjectIdentifiers.SecP256k1)) {
				return new PgpKdfParameters((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(IHashAlgorithmTags.SHA256), (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(ISymmetricKeyAlgorithmTags.AES_128));
			}
			else if (curveID.Equals(SecObjectIdentifiers.SecP384r1) || curveID.Equals(TeleTrusTObjectIdentifiers.BrainpoolP384R1)) {
				return new PgpKdfParameters((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(IHashAlgorithmTags.SHA384), (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(ISymmetricKeyAlgorithmTags.AES_192));
			}
			else if (curveID.Equals(SecObjectIdentifiers.SecP521r1) || curveID.Equals(TeleTrusTObjectIdentifiers.BrainpoolP512R1) || curveID.Equals(EdECObjectIdentifiers.id_X448)) {
				return new PgpKdfParameters((global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(IHashAlgorithmTags.SHA512), (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(ISymmetricKeyAlgorithmTags.AES_256));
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
