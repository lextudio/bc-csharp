namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using DigestUtils = Org.BouncyCastle.Pqc.Crypto.DigestUtils;
using DsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.DsaKeyParameters;
using ECKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECKeyParameters;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using Gost3410KeyParameters = Org.BouncyCastle.Crypto.Parameters.Gost3410KeyParameters;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using IDigest = Org.BouncyCastle.Crypto.IDigest;

internal partial class Utils {
	/// <summary>
	/// Return the DER encoding of the OID of a HashML-DSA / HashSLH-DSA pre-hash function (FIPS 204
	/// Algorithm 4, FIPS 205 Algorithm 23).
	/// </summary>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the digest is SHA-1 or has no known OID.</remarks>
	internal static byte[] GetPreHashOIDEncoding(IDigest digest) {
		string name = digest.AlgorithmName;
		if ("SHA-1".Equals(name)) {
			throw new System.ArgumentException("unsupported pre-hash digest: " + name);
		}
		try {
			return DigestUtils.GetDigestOid(name).GetEncoded(IAsn1Encoding.Der);
		}
		catch (System.IO.IOException e) {
			throw Exceptions.IllegalStateException("oid encoding failed", e);
		}
	}

	internal static ICryptoServiceProperties GetDefaultProperties(string algorithm, DsaKeyParameters k, bool forSigning) {
		return new DefaultServiceProperties(algorithm, ConstraintUtils.BitsOfSecurityFor(k.Parameters.P), k, GetPurpose(forSigning));
	}

	internal static ICryptoServiceProperties GetDefaultProperties(string algorithm, Gost3410KeyParameters k, bool forSigning) {
		return new DefaultServiceProperties(algorithm, ConstraintUtils.BitsOfSecurityFor(k.Parameters.P), k, GetPurpose(forSigning));
	}

	internal static ICryptoServiceProperties GetDefaultProperties(string algorithm, ECKeyParameters k, bool forSigning) {
		return new DefaultServiceProperties(algorithm, ConstraintUtils.BitsOfSecurityFor(k.Parameters.Curve), k, GetPurpose(forSigning));
	}

	internal static ICryptoServiceProperties GetDefaultProperties(string algorithm, int bitsOfSecurity, ICipherParameters k, bool forSigning) {
		return new DefaultServiceProperties(algorithm, bitsOfSecurity, k, GetPurpose(forSigning));
	}

	internal static CryptoServicePurpose GetPurpose(bool forSigning) {
		return forSigning ? CryptoServicePurpose.Signing : CryptoServicePurpose.Verifying;
	}
}
