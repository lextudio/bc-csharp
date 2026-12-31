namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECDHPublicBcpgKey = Org.BouncyCastle.Bcpg.ECDHPublicBcpgKey;
using IEdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.IEdECObjectIdentifiers;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using INttObjectIdentifiers = Org.BouncyCastle.Asn1.Ntt.INttObjectIdentifiers;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using X25519PublicBcpgKey = Org.BouncyCastle.Bcpg.X25519PublicBcpgKey;
using X448PublicBcpgKey = Org.BouncyCastle.Bcpg.X448PublicBcpgKey;

public partial class Rfc6637Utilities {
	private Rfc6637Utilities() {
	}

	// "Anonymous Sender    ", which is the octet sequence
	private static readonly byte[] ANONYMOUS_SENDER = Hex.Decode("416E6F6E796D6F75732053656E64657220202020");

	public static string GetXDHAlgorithm(PublicKeyPacket pubKeyData) {
		if (pubKeyData.Key is X25519PublicBcpgKey) {
			return "X25519withSHA256CKDF";
		}
		else if (pubKeyData.Key is X448PublicBcpgKey) {
			return "X448withSHA512CKDF";
		}
		ECDHPublicBcpgKey ecKey = (ECDHPublicBcpgKey)pubKeyData.Key;
		string curve = ecKey.CurveOid.Equals(IEdECObjectIdentifiers.id_X448) ? "X448" : "X25519";
		switch (ecKey.HashAlgorithm) {
		case unchecked((byte)(IHashAlgorithmTags.Sha256)):
			return curve + "withSHA256CKDF";
		case unchecked((byte)(IHashAlgorithmTags.Sha384)):
			return curve + "withSHA384CKDF";
		case unchecked((byte)(IHashAlgorithmTags.Sha512)):
			return curve + "withSHA512CKDF";
		default:
			throw new System.ArgumentException("Unknown hash algorithm specified: " + (sbyte)ecKey.HashAlgorithm);
		}
	}

	public static string GetAgreementAlgorithm(PublicKeyPacket pubKeyData) {
		ECDHPublicBcpgKey ecKey = (ECDHPublicBcpgKey)pubKeyData.Key;
		switch (ecKey.HashAlgorithm) {
		case unchecked((byte)(IHashAlgorithmTags.Sha256)):
			return "ECCDHwithSHA256CKDF";
		case unchecked((byte)(IHashAlgorithmTags.Sha384)):
			return "ECCDHwithSHA384CKDF";
		case unchecked((byte)(IHashAlgorithmTags.Sha512)):
			return "ECCDHwithSHA512CKDF";
		default:
			throw new System.ArgumentException("Unknown hash algorithm specified: " + (sbyte)ecKey.HashAlgorithm);
		}
	}

	public static DerObjectIdentifier GetKeyEncryptionOID(global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag algID) {
		int algID_ = ((int)algID);
		switch (algID_) {
		case ISymmetricKeyAlgorithmTags.Aes128:
			return INistObjectIdentifiers.IdAes128Wrap;
		case ISymmetricKeyAlgorithmTags.Aes192:
			return INistObjectIdentifiers.IdAes192Wrap;
		case ISymmetricKeyAlgorithmTags.Aes256:
			return INistObjectIdentifiers.IdAes256Wrap;
		//RFC3657
		case ISymmetricKeyAlgorithmTags.Camellia128:
			return INttObjectIdentifiers.IdCamellia128Wrap;
		case ISymmetricKeyAlgorithmTags.Camellia192:
			return INttObjectIdentifiers.IdCamellia192Wrap;
		case ISymmetricKeyAlgorithmTags.Camellia256:
			return INttObjectIdentifiers.IdCamellia256Wrap;
		default:
			throw new PgpException("unknown symmetric algorithm ID: " + algID_);
		}
	}

	// RFC 6637 - Section 8
	// curve_OID_len = (byte)len(curve_OID);
	// Param = curve_OID_len || curve_OID || public_key_alg_ID || 03
	// || 01 || KDF_hash_ID || KEK_alg_ID for AESKeyWrap || "Anonymous
	// Sender    " || recipient_fingerprint;
	// Z_len = the key size for the KEK_alg_ID used with AESKeyWrap
	// Compute Z = KDF( S, Z_len, Param );
	public static byte[] CreateUserKeyingMaterial(PublicKeyPacket pubKeyData, IKeyFingerPrintCalculator fingerPrintCalculator) {
		ByteArrayOutputStream pOut = new ByteArrayOutputStream();
		ECDHPublicBcpgKey ecKey = (ECDHPublicBcpgKey)pubKeyData.Key;
		byte[] encOid = ecKey.CurveOid.GetEncoded();
		pOut.Write(encOid, 1, encOid.Length - 1);
		pOut.Write(((int)pubKeyData.Algorithm));
		pOut.Write(0x03);
		pOut.Write(0x01);
		pOut.Write((sbyte)ecKey.HashAlgorithm);
		pOut.Write((sbyte)ecKey.SymmetricKeyAlgorithm);
		pOut.Write(ANONYMOUS_SENDER);
		byte[] fp = fingerPrintCalculator.CalculateFingerprint(pubKeyData);
		if (pubKeyData.Version == PublicKeyPacket.LibrePgp5) {
			pOut.Write(fp, 0, 20);
		}
		else {
			pOut.Write(fp);
		}
		return pOut.ToByteArray();
	}
}
