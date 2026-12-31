namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IGMObjectIdentifiers = Org.BouncyCastle.Asn1.GM.IGMObjectIdentifiers;
using HashAlgorithm = Org.BouncyCastle.Tls.HashAlgorithm;
using MacAlgorithm = Org.BouncyCastle.Tls.MacAlgorithm;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;
using PrfAlgorithm = Org.BouncyCastle.Tls.PrfAlgorithm;
using IRosstandartObjectIdentifiers = Org.BouncyCastle.Asn1.Rosstandart.IRosstandartObjectIdentifiers;
using SignatureAlgorithm = Org.BouncyCastle.Tls.SignatureAlgorithm;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;
using TlsUtilities = Org.BouncyCastle.Tls.TlsUtilities;
using IX509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.IX509ObjectIdentifiers;

public abstract partial class TlsCryptoUtilities {
	// "tls13 "
	private static readonly byte[] TLS13_PREFIX = new byte[] { 0x74, 0x6c, 0x73, 0x31, 0x33, 0x20 };

	// "dtls13" (RFC 9147 5.9: no trailing space, so that the expanded label stays within one hash block)
	private static readonly byte[] DTLS13_PREFIX = new byte[] { 0x64, 0x74, 0x6c, 0x73, 0x31, 0x33 };

	public static int GetHash(short hashAlgorithm) {
		switch (hashAlgorithm) {
		case HashAlgorithm.md5:
			return CryptoHashAlgorithm.md5;
		case HashAlgorithm.sha1:
			return CryptoHashAlgorithm.sha1;
		case HashAlgorithm.sha224:
			return CryptoHashAlgorithm.sha224;
		case HashAlgorithm.sha256:
			return CryptoHashAlgorithm.sha256;
		case HashAlgorithm.sha384:
			return CryptoHashAlgorithm.sha384;
		case HashAlgorithm.sha512:
			return CryptoHashAlgorithm.sha512;
		default:
			throw new System.ArgumentException("specified HashAlgorithm invalid: " + HashAlgorithm.GetText(hashAlgorithm));
		}
	}

	public static int GetHashForHmac(int macAlgorithm) {
		switch (macAlgorithm) {
		case MacAlgorithm.hmac_md5:
			return CryptoHashAlgorithm.md5;
		case MacAlgorithm.hmac_sha1:
			return CryptoHashAlgorithm.sha1;
		case MacAlgorithm.hmac_sha256:
			return CryptoHashAlgorithm.sha256;
		case MacAlgorithm.hmac_sha384:
			return CryptoHashAlgorithm.sha384;
		case MacAlgorithm.hmac_sha512:
			return CryptoHashAlgorithm.sha512;
		default:
			throw new System.ArgumentException("specified MACAlgorithm not an HMAC: " + MacAlgorithm.GetText(macAlgorithm));
		}
	}

	public static int GetHashForPrf(int prfAlgorithm) {
		switch (prfAlgorithm) {
		case PrfAlgorithm.ssl_prf_legacy:
		case PrfAlgorithm.tls_prf_legacy:
			throw new System.ArgumentException("legacy PRF not a valid algorithm");
		case PrfAlgorithm.tls_prf_sha256:
		case PrfAlgorithm.tls13_hkdf_sha256:
			return CryptoHashAlgorithm.sha256;
		case PrfAlgorithm.tls_prf_sha384:
		case PrfAlgorithm.tls13_hkdf_sha384:
			return CryptoHashAlgorithm.sha384;
		case PrfAlgorithm.tls13_hkdf_sm3:
			return CryptoHashAlgorithm.sm3;
		case PrfAlgorithm.tls_prf_gostr3411_2012_256:
			return CryptoHashAlgorithm.gostr3411_2012_256;
		default:
			throw new System.ArgumentException("unknown PRFAlgorithm: " + PrfAlgorithm.GetText(prfAlgorithm));
		}
	}

	public static int GetHashInternalSize(int cryptoHashAlgorithm) {
		switch (cryptoHashAlgorithm) {
		case CryptoHashAlgorithm.md5:
		case CryptoHashAlgorithm.sha1:
		case CryptoHashAlgorithm.sha224:
		case CryptoHashAlgorithm.sha256:
		case CryptoHashAlgorithm.sm3:
		case CryptoHashAlgorithm.gostr3411_2012_256:
			return 64;
		case CryptoHashAlgorithm.sha384:
		case CryptoHashAlgorithm.sha512:
			return 128;
		default:
			throw new System.ArgumentException();
		}
	}

	public static int GetHashOutputSize(int cryptoHashAlgorithm) {
		switch (cryptoHashAlgorithm) {
		case CryptoHashAlgorithm.md5:
			return 16;
		case CryptoHashAlgorithm.sha1:
			return 20;
		case CryptoHashAlgorithm.sha224:
			return 28;
		case CryptoHashAlgorithm.sha256:
		case CryptoHashAlgorithm.sm3:
		case CryptoHashAlgorithm.gostr3411_2012_256:
			return 32;
		case CryptoHashAlgorithm.sha384:
			return 48;
		case CryptoHashAlgorithm.sha512:
			return 64;
		default:
			throw new System.ArgumentException();
		}
	}

	public static DerObjectIdentifier GetOidForHash(int cryptoHashAlgorithm) {
		switch (cryptoHashAlgorithm) {
		case CryptoHashAlgorithm.md5:
			return IPkcsObjectIdentifiers.Md5;
		case CryptoHashAlgorithm.sha1:
			return IX509ObjectIdentifiers.IdSha1;
		case CryptoHashAlgorithm.sha224:
			return INistObjectIdentifiers.IdSha224;
		case CryptoHashAlgorithm.sha256:
			return INistObjectIdentifiers.IdSha256;
		case CryptoHashAlgorithm.sha384:
			return INistObjectIdentifiers.IdSha384;
		case CryptoHashAlgorithm.sha512:
			return INistObjectIdentifiers.IdSha512;
		case CryptoHashAlgorithm.sm3:
			return IGMObjectIdentifiers.sm3;
		case CryptoHashAlgorithm.gostr3411_2012_256:
			return IRosstandartObjectIdentifiers.id_tc26_gost_3411_12_256;
		default:
			throw new System.ArgumentException();
		}
	}

	public static int GetSignature(short signatureAlgorithm) {
		switch (signatureAlgorithm) {
		case SignatureAlgorithm.rsa:
			return CryptoSignatureAlgorithm.rsa;
		case SignatureAlgorithm.dsa:
			return CryptoSignatureAlgorithm.dsa;
		case SignatureAlgorithm.ecdsa:
			return CryptoSignatureAlgorithm.ecdsa;
		case SignatureAlgorithm.rsa_pss_rsae_sha256:
			return CryptoSignatureAlgorithm.rsa_pss_rsae_sha256;
		case SignatureAlgorithm.rsa_pss_rsae_sha384:
			return CryptoSignatureAlgorithm.rsa_pss_rsae_sha384;
		case SignatureAlgorithm.rsa_pss_rsae_sha512:
			return CryptoSignatureAlgorithm.rsa_pss_rsae_sha512;
		case SignatureAlgorithm.ed25519:
			return CryptoSignatureAlgorithm.ed25519;
		case SignatureAlgorithm.ed448:
			return CryptoSignatureAlgorithm.ed448;
		case SignatureAlgorithm.rsa_pss_pss_sha256:
			return CryptoSignatureAlgorithm.rsa_pss_pss_sha256;
		case SignatureAlgorithm.rsa_pss_pss_sha384:
			return CryptoSignatureAlgorithm.rsa_pss_pss_sha384;
		case SignatureAlgorithm.rsa_pss_pss_sha512:
			return CryptoSignatureAlgorithm.rsa_pss_pss_sha512;
		case SignatureAlgorithm.ecdsa_brainpoolP256r1tls13_sha256:
			return CryptoSignatureAlgorithm.ecdsa_brainpoolP256r1tls13_sha256;
		case SignatureAlgorithm.ecdsa_brainpoolP384r1tls13_sha384:
			return CryptoSignatureAlgorithm.ecdsa_brainpoolP384r1tls13_sha384;
		case SignatureAlgorithm.ecdsa_brainpoolP512r1tls13_sha512:
			return CryptoSignatureAlgorithm.ecdsa_brainpoolP512r1tls13_sha512;
		case SignatureAlgorithm.gostr34102012_256:
			return CryptoSignatureAlgorithm.gostr34102012_256;
		case SignatureAlgorithm.gostr34102012_512:
			return CryptoSignatureAlgorithm.gostr34102012_512;
		default:
			throw new System.ArgumentException("specified SignatureAlgorithm invalid: " + SignatureAlgorithm.GetText(signatureAlgorithm));
		}
	}

	/// <summary>
	/// HKDF-Expand-Label as defined in RFC 8446 7.1, with the "tls13 " label prefix. This is the TLS 1.3 form; for
	/// DTLS 1.3 use <see cref="TlsCryptoUtilities.HkdfExpandLabel"/>, since RFC 9147 5.9
	/// requires the "dtls13" prefix there.
	/// </summary>
	public static ITlsSecret HkdfExpandLabel(ITlsSecret secret, int cryptoHashAlgorithm, string label, byte[] context, int length) {
		return HkdfExpandLabel(secret, cryptoHashAlgorithm, label, context, length, false);
	}

	/// <summary>
	/// HKDF-Expand-Label as defined in RFC 8446 7.1, with the label prefix selected by the protocol: "tls13 " for
	/// TLS 1.3, or "dtls13" for DTLS 1.3 (RFC 9147 5.9, which requires this for key separation between the two).
	/// </summary>
	/// <param name="isDTLS">true to use the DTLS 1.3 label prefix, false for the TLS 1.3 one.</param>
	public static ITlsSecret HkdfExpandLabel(ITlsSecret secret, int cryptoHashAlgorithm, string label, byte[] context, int length, bool isDTLS) {
		int labelLength = label.Length;
		if (labelLength < 1) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		byte[] prefix = isDTLS ? DTLS13_PREFIX : TLS13_PREFIX;
		int contextLength = context.Length;
		int expandedLabelLength = prefix.Length + labelLength;
		byte[] hkdfLabel = new byte[2 + (1 + expandedLabelLength) + (1 + contextLength)];
		// uint16 length
		{
			TlsUtilities.CheckUint16(length);
			TlsUtilities.WriteUint16(length, hkdfLabel, 0);
		}
		// opaque label<7..255>
		{
			TlsUtilities.CheckUint8(expandedLabelLength);
			TlsUtilities.WriteUint8(expandedLabelLength, hkdfLabel, 2);
			JavaSystem.Arraycopy(prefix, 0, hkdfLabel, 2 + 1, prefix.Length);
			int labelPos = 2 + (1 + prefix.Length);
			for (int i = 0; i < labelLength; ++i) {
				char c = label[i];
				hkdfLabel[labelPos + i] = (byte)c;
			}
		}
		// context
		{
			TlsUtilities.WriteOpaque8(context, hkdfLabel, 2 + (1 + expandedLabelLength));
		}
		return secret.HkdfExpand(cryptoHashAlgorithm, hkdfLabel, length);
	}
}
