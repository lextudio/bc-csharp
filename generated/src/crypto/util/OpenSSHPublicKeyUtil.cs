namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DsaParameters = Org.BouncyCastle.Crypto.Parameters.DsaParameters;
using DsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.DsaPublicKeyParameters;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECNamedDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECNamedDomainParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using Ed25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PublicKeyParameters;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;

/// <summary>OpenSSHPublicKeyUtil utility classes for parsing OpenSSH public keys.</summary>
public partial class OpenSshPublicKeyUtilities {
	private OpenSshPublicKeyUtilities() {
	}

	private const string RSA = "ssh-rsa";

	private const string ECDSA = "ecdsa";

	private const string ED_25519 = "ssh-ed25519";

	private const string DSS = "ssh-dss";

	private const string FIDO2_EC_P256 = "sk-ecdsa-sha2-nistp256@openssh.com";

	private const string FIDO_ED_25519 = "sk-ssh-ed25519@openssh.com";

	/// <summary>Parse a public key.</summary>
	/// <param name="encoded">The key.</param>
	/// <returns>An AsymmetricKeyParameter instance.</returns>
	/// <remarks>This method accepts the bytes that are Base64 encoded in an OpenSSH public key file.</remarks>
	public static AsymmetricKeyParameter ParsePublicKey(byte[] encoded) {
		SshBuffer buffer = new SshBuffer(encoded);
		return ParsePublicKey(buffer);
	}

	/// <summary>Encode a public key from an AsymmetricKeyParameter instance.</summary>
	/// <param name="cipherParameters">The key to encode.</param>
	/// <returns>the key OpenSSH encoded.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static byte[] EncodePublicKey(AsymmetricKeyParameter cipherParameters) {
		if (cipherParameters == null) {
			throw new System.ArgumentException("cipherParameters was null.");
		}
		if (cipherParameters is RsaKeyParameters) {
			if (cipherParameters.IsPrivate) {
				throw new System.ArgumentException("RSAKeyParamaters was for encryption");
			}
			RsaKeyParameters rsaPubKey = (RsaKeyParameters)cipherParameters;
			SshBuilder builder = new SshBuilder();
			builder.WriteString(RSA);
			builder.WriteBigNum(rsaPubKey.Exponent);
			builder.WriteBigNum(rsaPubKey.Modulus);
			return builder.GetBytes();
		}
		else if (cipherParameters is ECPublicKeyParameters) {
			ECPublicKeyParameters publicKey = (ECPublicKeyParameters)cipherParameters;
			ECDomainParameters ec = publicKey.Parameters;
			SshBuilder builder = new SshBuilder();
			//
			// checked for named curve parameters..
			//
			string name = SshNamedCurves.GetNameForParameters(ec);
			if (name == null) {
				throw new System.ArgumentException("unable to derive ssh curve name for " + ec.Curve.GetType().GetName());
			}
			builder.WriteString(ECDSA + "-sha2-" + name);
			// Magic
			builder.WriteString(name);
			builder.WriteBlock(publicKey.Q.GetEncoded(false));
			//Uncompressed
			return builder.GetBytes();
		}
		else if (cipherParameters is DsaPublicKeyParameters) {
			DsaPublicKeyParameters publicKey = (DsaPublicKeyParameters)cipherParameters;
			DsaParameters dsa = publicKey.Parameters;
			SshBuilder builder = new SshBuilder();
			builder.WriteString(DSS);
			builder.WriteBigNum(dsa.P);
			builder.WriteBigNum(dsa.Q);
			builder.WriteBigNum(dsa.G);
			builder.WriteBigNum(publicKey.Y);
			return builder.GetBytes();
		}
		else if (cipherParameters is Ed25519PublicKeyParameters) {
			Ed25519PublicKeyParameters publicKey = (Ed25519PublicKeyParameters)cipherParameters;
			SshBuilder builder = new SshBuilder();
			builder.WriteString(ED_25519);
			builder.WriteBlock(publicKey.GetEncoded());
			return builder.GetBytes();
		}
		throw new System.ArgumentException("unable to convert " + cipherParameters.GetType().GetName() + " to public key");
	}

	/// <summary>Parse a public key from an SSHBuffer instance.</summary>
	/// <param name="buffer">containing the SSH public key.</param>
	/// <returns>A CipherParameters instance.</returns>
	public static AsymmetricKeyParameter ParsePublicKey(SshBuffer buffer) {
		AsymmetricKeyParameter result = null;
		string magic = buffer.ReadString();
		if (RSA.Equals(magic)) {
			BigInteger e = buffer.ReadBigNumPositive();
			BigInteger n = buffer.ReadBigNumPositive();
			result = new RsaKeyParameters(false, n, e);
		}
		else if (DSS.Equals(magic)) {
			BigInteger p = buffer.ReadBigNumPositive();
			BigInteger q = buffer.ReadBigNumPositive();
			BigInteger g = buffer.ReadBigNumPositive();
			BigInteger pubKey = buffer.ReadBigNumPositive();
			result = new DsaPublicKeyParameters(pubKey, new DsaParameters(p, q, g));
		}
		else if (magic.StartsWithOrdinal(ECDSA)) {
			string curveName = buffer.ReadString();
			DerObjectIdentifier oid = SshNamedCurves.GetByName(curveName);
			X9ECParameters x9ECParameters = SshNamedCurves.GetParameters(oid);
			if (x9ECParameters == null) {
				throw new System.InvalidOperationException("unable to find curve for " + magic + " using curve name " + curveName);
			}
			ECCurve curve = x9ECParameters.Curve;
			byte[] pointRaw = buffer.ReadBlock();
			result = new ECPublicKeyParameters(curve.DecodePoint(pointRaw), new ECNamedDomainParameters(oid, x9ECParameters));
		}
		else if (magic.Equals(FIDO2_EC_P256)) {
			string curveName = buffer.ReadString();
			DerObjectIdentifier oid = SshNamedCurves.GetByName(curveName);
			X9ECParameters x9ECParameters = SshNamedCurves.GetParameters(oid);
			if (x9ECParameters == null) {
				throw new System.InvalidOperationException("unable to find curve for " + magic + " using curve name " + curveName);
			}
			ECCurve curve = x9ECParameters.Curve;
			byte[] pointRaw = buffer.ReadBlock();
			// TODO: at the moment we have no use for this, but it's there.
			string application = buffer.ReadString();
			result = new ECPublicKeyParameters(curve.DecodePoint(pointRaw), new ECNamedDomainParameters(oid, x9ECParameters));
		}
		else if (ED_25519.Equals(magic)) {
			byte[] pubKeyBytes = buffer.ReadBlock();
			if (pubKeyBytes.Length != Ed25519PublicKeyParameters.KeySize) {
				throw new System.InvalidOperationException("public key value of wrong length");
			}
			result = new Ed25519PublicKeyParameters(pubKeyBytes, 0);
		}
		else if (FIDO_ED_25519.Equals(magic)) {
			byte[] pubKeyBytes = buffer.ReadBlock();
			if (pubKeyBytes.Length != Ed25519PublicKeyParameters.KeySize) {
				throw new System.InvalidOperationException("public key value of wrong length");
			}
			// TODO: at the moment we have no use for this, but it's there.
			string application = buffer.ReadString();
			result = new Ed25519PublicKeyParameters(pubKeyBytes, 0);
		}
		if (result == null) {
			throw new System.ArgumentException("unable to parse key");
		}
		if (buffer.HasRemaining()) {
			throw new System.ArgumentException("decoded key has trailing data");
		}
		return result;
	}
}
