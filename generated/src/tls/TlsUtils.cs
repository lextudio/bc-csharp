namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1InputStream = Org.BouncyCastle.Asn1.Asn1InputStream;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BsiObjectIdentifiers = Org.BouncyCastle.Asn1.Bsi.BsiObjectIdentifiers;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using EacObjectIdentifiers = Org.BouncyCastle.Asn1.Eac.EacObjectIdentifiers;
using EdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.EdECObjectIdentifiers;
using GMObjectIdentifiers = Org.BouncyCastle.Asn1.GM.GMObjectIdentifiers;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using Integers = Org.BouncyCastle.Utilities.Integers;
using NistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.NistObjectIdentifiers;
using OcspResponse = Org.BouncyCastle.Asn1.Ocsp.OcspResponse;
using OiwObjectIdentifiers = Org.BouncyCastle.Asn1.Oiw.OiwObjectIdentifiers;
using PkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers;
using RosstandartObjectIdentifiers = Org.BouncyCastle.Asn1.Rosstandart.RosstandartObjectIdentifiers;
using RsassapsSparams = Org.BouncyCastle.Asn1.Pkcs.RsassapsSparams;
using Shorts = Org.BouncyCastle.Utilities.Shorts;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;
using Tls13Verifier = Org.BouncyCastle.Tls.Crypto.Tls13Verifier;
using TlsAgreement = Org.BouncyCastle.Tls.Crypto.TlsAgreement;
using TlsCertificate = Org.BouncyCastle.Tls.Crypto.TlsCertificate;
using TlsCipher = Org.BouncyCastle.Tls.Crypto.TlsCipher;
using TlsCrypto = Org.BouncyCastle.Tls.Crypto.TlsCrypto;
using TlsCryptoParameters = Org.BouncyCastle.Tls.Crypto.TlsCryptoParameters;
using TlsCryptoUtilities = Org.BouncyCastle.Tls.Crypto.TlsCryptoUtilities;
using TlsDHConfig = Org.BouncyCastle.Tls.Crypto.TlsDHConfig;
using TlsECConfig = Org.BouncyCastle.Tls.Crypto.TlsECConfig;
using TlsEncryptor = Org.BouncyCastle.Tls.Crypto.TlsEncryptor;
using TlsHash = Org.BouncyCastle.Tls.Crypto.TlsHash;
using TlsHashOutputStream = Org.BouncyCastle.Tls.Crypto.TlsHashOutputStream;
using TlsHybridAgreement = Org.BouncyCastle.Tls.Crypto.TlsHybridAgreement;
using TlsKemConfig = Org.BouncyCastle.Tls.Crypto.TlsKemConfig;
using TlsSecret = Org.BouncyCastle.Tls.Crypto.TlsSecret;
using TlsStreamSigner = Org.BouncyCastle.Tls.Crypto.TlsStreamSigner;
using TlsStreamVerifier = Org.BouncyCastle.Tls.Crypto.TlsStreamVerifier;
using TlsVerifier = Org.BouncyCastle.Tls.Crypto.TlsVerifier;
using X509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.X509ObjectIdentifiers;
using X9ObjectIdentifiers = Org.BouncyCastle.Asn1.X9.X9ObjectIdentifiers;

/*
 * Some helper functions for the TLS API.
 */
public partial class TlsUtilities {
	private static byte[] DOWNGRADE_TLS11 = Hex.DecodeStrict("444F574E47524400");

	private static byte[] DOWNGRADE_TLS12 = Hex.DecodeStrict("444F574E47524401");

	// Map OID strings to HashAlgorithm values
	private static readonly Hashtable<object, object> CERT_SIG_ALG_OIDS = CreateCertSigAlgOIDs();

	private static readonly Vector<object> DEFAULT_SUPPORTED_SIG_ALGS = CreateDefaultSupportedSigAlgs();

	private static void AddCertSigAlgOID(Hashtable<object, object> h, DerObjectIdentifier oid, SignatureAndHashAlgorithm sigAndHash) {
		h.Put(oid.Id, sigAndHash);
	}

	private static void AddCertSigAlgOID(Hashtable<object, object> h, DerObjectIdentifier oid, short hashAlgorithm, short signatureAlgorithm) {
		AddCertSigAlgOID(h, oid, SignatureAndHashAlgorithm.GetInstance(hashAlgorithm, signatureAlgorithm));
	}

	private static Hashtable<object, object> CreateCertSigAlgOIDs() {
		Hashtable<object, object> h = new Hashtable<object, object>();
		AddCertSigAlgOID(h, NistObjectIdentifiers.DsaWithSha224, HashAlgorithm.sha224, SignatureAlgorithm.dsa);
		AddCertSigAlgOID(h, NistObjectIdentifiers.DsaWithSha256, HashAlgorithm.sha256, SignatureAlgorithm.dsa);
		AddCertSigAlgOID(h, NistObjectIdentifiers.DsaWithSha384, HashAlgorithm.sha384, SignatureAlgorithm.dsa);
		AddCertSigAlgOID(h, NistObjectIdentifiers.DsaWithSha512, HashAlgorithm.sha512, SignatureAlgorithm.dsa);
		AddCertSigAlgOID(h, OiwObjectIdentifiers.DsaWithSha1, HashAlgorithm.sha1, SignatureAlgorithm.dsa);
		AddCertSigAlgOID(h, OiwObjectIdentifiers.Sha1WithRsa, HashAlgorithm.sha1, SignatureAlgorithm.rsa);
		AddCertSigAlgOID(h, PkcsObjectIdentifiers.Sha1WithRsaEncryption, HashAlgorithm.sha1, SignatureAlgorithm.rsa);
		AddCertSigAlgOID(h, PkcsObjectIdentifiers.Sha224WithRsaEncryption, HashAlgorithm.sha224, SignatureAlgorithm.rsa);
		AddCertSigAlgOID(h, PkcsObjectIdentifiers.Sha256WithRsaEncryption, HashAlgorithm.sha256, SignatureAlgorithm.rsa);
		AddCertSigAlgOID(h, PkcsObjectIdentifiers.Sha384WithRsaEncryption, HashAlgorithm.sha384, SignatureAlgorithm.rsa);
		AddCertSigAlgOID(h, PkcsObjectIdentifiers.Sha512WithRsaEncryption, HashAlgorithm.sha512, SignatureAlgorithm.rsa);
		AddCertSigAlgOID(h, X9ObjectIdentifiers.ECDsaWithSha1, HashAlgorithm.sha1, SignatureAlgorithm.ecdsa);
		AddCertSigAlgOID(h, X9ObjectIdentifiers.ECDsaWithSha224, HashAlgorithm.sha224, SignatureAlgorithm.ecdsa);
		AddCertSigAlgOID(h, X9ObjectIdentifiers.ECDsaWithSha256, HashAlgorithm.sha256, SignatureAlgorithm.ecdsa);
		AddCertSigAlgOID(h, X9ObjectIdentifiers.ECDsaWithSha384, HashAlgorithm.sha384, SignatureAlgorithm.ecdsa);
		AddCertSigAlgOID(h, X9ObjectIdentifiers.ECDsaWithSha512, HashAlgorithm.sha512, SignatureAlgorithm.ecdsa);
		AddCertSigAlgOID(h, X9ObjectIdentifiers.IdDsaWithSha1, HashAlgorithm.sha1, SignatureAlgorithm.dsa);
		AddCertSigAlgOID(h, EacObjectIdentifiers.id_TA_ECDSA_SHA_1, HashAlgorithm.sha1, SignatureAlgorithm.ecdsa);
		AddCertSigAlgOID(h, EacObjectIdentifiers.id_TA_ECDSA_SHA_224, HashAlgorithm.sha224, SignatureAlgorithm.ecdsa);
		AddCertSigAlgOID(h, EacObjectIdentifiers.id_TA_ECDSA_SHA_256, HashAlgorithm.sha256, SignatureAlgorithm.ecdsa);
		AddCertSigAlgOID(h, EacObjectIdentifiers.id_TA_ECDSA_SHA_384, HashAlgorithm.sha384, SignatureAlgorithm.ecdsa);
		AddCertSigAlgOID(h, EacObjectIdentifiers.id_TA_ECDSA_SHA_512, HashAlgorithm.sha512, SignatureAlgorithm.ecdsa);
		AddCertSigAlgOID(h, EacObjectIdentifiers.id_TA_RSA_v1_5_SHA_1, HashAlgorithm.sha1, SignatureAlgorithm.rsa);
		AddCertSigAlgOID(h, EacObjectIdentifiers.id_TA_RSA_v1_5_SHA_256, HashAlgorithm.sha256, SignatureAlgorithm.rsa);
		AddCertSigAlgOID(h, BsiObjectIdentifiers.ecdsa_plain_SHA1, HashAlgorithm.sha1, SignatureAlgorithm.ecdsa);
		AddCertSigAlgOID(h, BsiObjectIdentifiers.ecdsa_plain_SHA224, HashAlgorithm.sha224, SignatureAlgorithm.ecdsa);
		AddCertSigAlgOID(h, BsiObjectIdentifiers.ecdsa_plain_SHA256, HashAlgorithm.sha256, SignatureAlgorithm.ecdsa);
		AddCertSigAlgOID(h, BsiObjectIdentifiers.ecdsa_plain_SHA384, HashAlgorithm.sha384, SignatureAlgorithm.ecdsa);
		AddCertSigAlgOID(h, BsiObjectIdentifiers.ecdsa_plain_SHA512, HashAlgorithm.sha512, SignatureAlgorithm.ecdsa);
		AddCertSigAlgOID(h, EdECObjectIdentifiers.id_Ed25519, SignatureAndHashAlgorithm.ed25519);
		AddCertSigAlgOID(h, EdECObjectIdentifiers.id_Ed448, SignatureAndHashAlgorithm.ed448);
		AddCertSigAlgOID(h, NistObjectIdentifiers.id_ml_dsa_44, SignatureAndHashAlgorithm.mldsa44);
		AddCertSigAlgOID(h, NistObjectIdentifiers.id_ml_dsa_65, SignatureAndHashAlgorithm.mldsa65);
		AddCertSigAlgOID(h, NistObjectIdentifiers.id_ml_dsa_87, SignatureAndHashAlgorithm.mldsa87);
		AddCertSigAlgOID(h, NistObjectIdentifiers.id_slh_dsa_sha2_128s, SignatureAndHashAlgorithm.slhdsa_sha2_128s);
		AddCertSigAlgOID(h, NistObjectIdentifiers.id_slh_dsa_sha2_128f, SignatureAndHashAlgorithm.slhdsa_sha2_128f);
		AddCertSigAlgOID(h, NistObjectIdentifiers.id_slh_dsa_sha2_192s, SignatureAndHashAlgorithm.slhdsa_sha2_192s);
		AddCertSigAlgOID(h, NistObjectIdentifiers.id_slh_dsa_sha2_192f, SignatureAndHashAlgorithm.slhdsa_sha2_192f);
		AddCertSigAlgOID(h, NistObjectIdentifiers.id_slh_dsa_sha2_256s, SignatureAndHashAlgorithm.slhdsa_sha2_256s);
		AddCertSigAlgOID(h, NistObjectIdentifiers.id_slh_dsa_sha2_256f, SignatureAndHashAlgorithm.slhdsa_sha2_256f);
		AddCertSigAlgOID(h, NistObjectIdentifiers.id_slh_dsa_shake_128s, SignatureAndHashAlgorithm.slhdsa_shake_128s);
		AddCertSigAlgOID(h, NistObjectIdentifiers.id_slh_dsa_shake_128f, SignatureAndHashAlgorithm.slhdsa_shake_128f);
		AddCertSigAlgOID(h, NistObjectIdentifiers.id_slh_dsa_shake_192s, SignatureAndHashAlgorithm.slhdsa_shake_192s);
		AddCertSigAlgOID(h, NistObjectIdentifiers.id_slh_dsa_shake_192f, SignatureAndHashAlgorithm.slhdsa_shake_192f);
		AddCertSigAlgOID(h, NistObjectIdentifiers.id_slh_dsa_shake_256s, SignatureAndHashAlgorithm.slhdsa_shake_256s);
		AddCertSigAlgOID(h, NistObjectIdentifiers.id_slh_dsa_shake_256f, SignatureAndHashAlgorithm.slhdsa_shake_256f);
		AddCertSigAlgOID(h, RosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_256, SignatureAndHashAlgorithm.gostr34102012_256);
		AddCertSigAlgOID(h, RosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_512, SignatureAndHashAlgorithm.gostr34102012_512);
		AddCertSigAlgOID(h, GMObjectIdentifiers.sm2sign_with_sm3, SignatureAndHashAlgorithm.sm2sig_sm3);
		return h;
	}

	private static Vector<object> CreateDefaultSupportedSigAlgs() {
		Vector<object> result = new Vector<object>();
		result.AddElement(SignatureAndHashAlgorithm.ed25519);
		result.AddElement(SignatureAndHashAlgorithm.ed448);
		result.AddElement(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha256, SignatureAlgorithm.ecdsa));
		result.AddElement(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha384, SignatureAlgorithm.ecdsa));
		result.AddElement(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha512, SignatureAlgorithm.ecdsa));
		result.AddElement(SignatureAndHashAlgorithm.rsa_pss_pss_sha256);
		result.AddElement(SignatureAndHashAlgorithm.rsa_pss_pss_sha384);
		result.AddElement(SignatureAndHashAlgorithm.rsa_pss_pss_sha512);
		result.AddElement(SignatureAndHashAlgorithm.rsa_pss_rsae_sha256);
		result.AddElement(SignatureAndHashAlgorithm.rsa_pss_rsae_sha384);
		result.AddElement(SignatureAndHashAlgorithm.rsa_pss_rsae_sha512);
		result.AddElement(SignatureAndHashAlgorithm.mldsa44);
		result.AddElement(SignatureAndHashAlgorithm.mldsa65);
		result.AddElement(SignatureAndHashAlgorithm.mldsa87);
		result.AddElement(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha256, SignatureAlgorithm.rsa));
		result.AddElement(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha384, SignatureAlgorithm.rsa));
		result.AddElement(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha512, SignatureAlgorithm.rsa));
		result.AddElement(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha256, SignatureAlgorithm.dsa));
		result.AddElement(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha384, SignatureAlgorithm.dsa));
		result.AddElement(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha512, SignatureAlgorithm.dsa));
		result.AddElement(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha224, SignatureAlgorithm.ecdsa));
		result.AddElement(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha224, SignatureAlgorithm.rsa));
		result.AddElement(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha224, SignatureAlgorithm.dsa));
		result.AddElement(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha1, SignatureAlgorithm.ecdsa));
		result.AddElement(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha1, SignatureAlgorithm.rsa));
		result.AddElement(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha1, SignatureAlgorithm.dsa));
		return result;
	}

	public static readonly byte[] EmptyBytes = new byte[0];

	public static readonly short[] EmptyShorts = new short[0];

	public static readonly int[] EmptyInts = new int[0];

	public static readonly long[] EmptyLongs = new long[0];

	public static readonly string[] EmptyStrings = new string[0];

	internal const short MINIMUM_HASH_STRICT = HashAlgorithm.sha1;

	internal const short MINIMUM_HASH_PREFERRED = HashAlgorithm.sha256;

	public static void CheckUint8(short i) {
		if (!IsValidUint8(i)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public static void CheckUint8(int i) {
		if (!IsValidUint8(i)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public static void CheckUint8(long i) {
		if (!IsValidUint8(i)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public static void CheckUint16(int i) {
		if (!IsValidUint16(i)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public static void CheckUint16(long i) {
		if (!IsValidUint16(i)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public static void CheckUint24(int i) {
		if (!IsValidUint24(i)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public static void CheckUint24(long i) {
		if (!IsValidUint24(i)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public static void CheckUint32(long i) {
		if (!IsValidUint32(i)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public static void CheckUint48(long i) {
		if (!IsValidUint48(i)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public static void CheckUint64(long i) {
		if (!IsValidUint64(i)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public static bool IsValidUint8(short i) {
		return (i & 0xFF) == i;
	}

	public static bool IsValidUint8(int i) {
		return (i & 0xFF) == i;
	}

	public static bool IsValidUint8(long i) {
		return (i & 0xFFL) == i;
	}

	public static bool IsValidUint16(int i) {
		return (i & 0xFFFF) == i;
	}

	public static bool IsValidUint16(long i) {
		return (i & 0xFFFFL) == i;
	}

	public static bool IsValidUint24(int i) {
		return (i & 0xFFFFFF) == i;
	}

	public static bool IsValidUint24(long i) {
		return (i & 0xFFFFFFL) == i;
	}

	public static bool IsValidUint32(long i) {
		return (i & 0xFFFFFFFFL) == i;
	}

	public static bool IsValidUint48(long i) {
		return (i & 0xFFFFFFFFFFFFL) == i;
	}

	public static bool IsValidUint64(long i) {
		return true;
	}

	public static bool IsSsl(TlsContext context) {
		return context.ServerVersion.IsSsl;
	}

	public static bool IsTlsV10(ProtocolVersion version) {
		return ProtocolVersion.TLSv10.IsEqualOrEarlierVersionOf(version.GetEquivalentTlsVersion());
	}

	public static bool IsTlsV10(TlsContext context) {
		return IsTlsV10(context.ServerVersion);
	}

	public static bool IsTlsV11(ProtocolVersion version) {
		return ProtocolVersion.TLSv11.IsEqualOrEarlierVersionOf(version.GetEquivalentTlsVersion());
	}

	public static bool IsTlsV11(TlsContext context) {
		return IsTlsV11(context.ServerVersion);
	}

	public static bool IsTlsV12(ProtocolVersion version) {
		return ProtocolVersion.TLSv12.IsEqualOrEarlierVersionOf(version.GetEquivalentTlsVersion());
	}

	public static bool IsTlsV12(TlsContext context) {
		return IsTlsV12(context.ServerVersion);
	}

	public static bool IsTlsV13(ProtocolVersion version) {
		return ProtocolVersion.TLSv13.IsEqualOrEarlierVersionOf(version.GetEquivalentTlsVersion());
	}

	public static bool IsTlsV13(TlsContext context) {
		return IsTlsV13(context.ServerVersion);
	}

	public static void WriteUint8(short i, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		output_.Write(i);
	}

	public static void WriteUint8(int i, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		output_.Write(i);
	}

	public static void WriteUint8(short i, byte[] buf, int offset) {
		buf[offset] = (byte)i;
	}

	public static void WriteUint8(int i, byte[] buf, int offset) {
		buf[offset] = (byte)i;
	}

	public static void WriteUint16(int i, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		output_.Write(i >>> 8);
		output_.Write(i);
	}

	public static void WriteUint16(int i, byte[] buf, int offset) {
		buf[offset] = (byte)(i >>> 8);
		buf[offset + 1] = (byte)i;
	}

	public static void WriteUint24(int i, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		output_.Write((sbyte)((byte)(i >>> 16)));
		output_.Write((sbyte)((byte)(i >>> 8)));
		output_.Write((sbyte)((byte)i));
	}

	public static void WriteUint24(int i, byte[] buf, int offset) {
		buf[offset] = (byte)(i >>> 16);
		buf[offset + 1] = (byte)(i >>> 8);
		buf[offset + 2] = (byte)i;
	}

	public static void WriteUint32(long i, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		output_.Write((sbyte)((byte)(i >>> 24)));
		output_.Write((sbyte)((byte)(i >>> 16)));
		output_.Write((sbyte)((byte)(i >>> 8)));
		output_.Write((sbyte)((byte)i));
	}

	public static void WriteUint32(long i, byte[] buf, int offset) {
		buf[offset] = (byte)(i >>> 24);
		buf[offset + 1] = (byte)(i >>> 16);
		buf[offset + 2] = (byte)(i >>> 8);
		buf[offset + 3] = (byte)i;
	}

	public static void WriteUint48(long i, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		output_.Write((sbyte)((byte)(i >>> 40)));
		output_.Write((sbyte)((byte)(i >>> 32)));
		output_.Write((sbyte)((byte)(i >>> 24)));
		output_.Write((sbyte)((byte)(i >>> 16)));
		output_.Write((sbyte)((byte)(i >>> 8)));
		output_.Write((sbyte)((byte)i));
	}

	public static void WriteUint48(long i, byte[] buf, int offset) {
		buf[offset] = (byte)(i >>> 40);
		buf[offset + 1] = (byte)(i >>> 32);
		buf[offset + 2] = (byte)(i >>> 24);
		buf[offset + 3] = (byte)(i >>> 16);
		buf[offset + 4] = (byte)(i >>> 8);
		buf[offset + 5] = (byte)i;
	}

	public static void WriteUint64(long i, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		output_.Write((sbyte)((byte)(i >>> 56)));
		output_.Write((sbyte)((byte)(i >>> 48)));
		output_.Write((sbyte)((byte)(i >>> 40)));
		output_.Write((sbyte)((byte)(i >>> 32)));
		output_.Write((sbyte)((byte)(i >>> 24)));
		output_.Write((sbyte)((byte)(i >>> 16)));
		output_.Write((sbyte)((byte)(i >>> 8)));
		output_.Write((sbyte)((byte)i));
	}

	public static void WriteUint64(long i, byte[] buf, int offset) {
		buf[offset] = (byte)(i >>> 56);
		buf[offset + 1] = (byte)(i >>> 48);
		buf[offset + 2] = (byte)(i >>> 40);
		buf[offset + 3] = (byte)(i >>> 32);
		buf[offset + 4] = (byte)(i >>> 24);
		buf[offset + 5] = (byte)(i >>> 16);
		buf[offset + 6] = (byte)(i >>> 8);
		buf[offset + 7] = (byte)i;
	}

	public static void WriteOpaque8(byte[] buf, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		CheckUint8(buf.Length);
		WriteUint8(buf.Length, output_);
		output_.Write(buf);
	}

	public static void WriteOpaque8(byte[] data, byte[] buf, int off) {
		CheckUint8(data.Length);
		WriteUint8(data.Length, buf, off);
		JavaSystem.Arraycopy(data, 0, buf, off + 1, data.Length);
	}

	public static void WriteOpaque16(byte[] buf, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		CheckUint16(buf.Length);
		WriteUint16(buf.Length, output_);
		output_.Write(buf);
	}

	public static void WriteOpaque16(byte[] data, byte[] buf, int off) {
		CheckUint16(data.Length);
		WriteUint16(data.Length, buf, off);
		JavaSystem.Arraycopy(data, 0, buf, off + 2, data.Length);
	}

	public static void WriteOpaque24(byte[] buf, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		CheckUint24(buf.Length);
		WriteUint24(buf.Length, output_);
		output_.Write(buf);
	}

	public static void WriteOpaque24(byte[] data, byte[] buf, int off) {
		CheckUint24(data.Length);
		WriteUint24(data.Length, buf, off);
		JavaSystem.Arraycopy(data, 0, buf, off + 3, data.Length);
	}

	public static void WriteUint8Array(short[] uints, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		for (int i = 0; i < uints.Length; ++i) {
			WriteUint8(uints[i], output_);
		}
	}

	public static void WriteUint8Array(short[] uints, byte[] buf, int offset) {
		for (int i = 0; i < uints.Length; ++i) {
			WriteUint8(uints[i], buf, offset);
			++offset;
		}
	}

	public static void WriteUint8ArrayWithUint8Length(short[] uints, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		CheckUint8(uints.Length);
		WriteUint8(uints.Length, output_);
		WriteUint8Array(uints, output_);
	}

	public static void WriteUint8ArrayWithUint8Length(short[] uints, byte[] buf, int offset) {
		CheckUint8(uints.Length);
		WriteUint8(uints.Length, buf, offset);
		WriteUint8Array(uints, buf, offset + 1);
	}

	public static void WriteUint16Array(int[] uints, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		for (int i = 0; i < uints.Length; ++i) {
			WriteUint16(uints[i], output_);
		}
	}

	public static void WriteUint16Array(int[] uints, byte[] buf, int offset) {
		for (int i = 0; i < uints.Length; ++i) {
			WriteUint16(uints[i], buf, offset);
			offset += 2;
		}
	}

	public static void WriteUint16ArrayWithUint8Length(int[] uints, byte[] buf, int offset) {
		int length = 2 * uints.Length;
		CheckUint8(length);
		WriteUint8(length, buf, offset);
		WriteUint16Array(uints, buf, offset + 1);
	}

	public static void WriteUint16ArrayWithUint16Length(int[] uints, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		int length = 2 * uints.Length;
		CheckUint16(length);
		WriteUint16(length, output_);
		WriteUint16Array(uints, output_);
	}

	public static void WriteUint16ArrayWithUint16Length(int[] uints, byte[] buf, int offset) {
		int length = 2 * uints.Length;
		CheckUint16(length);
		WriteUint16(length, buf, offset);
		WriteUint16Array(uints, buf, offset + 2);
	}

	public static byte[] DecodeOpaque8(byte[] buf) {
		return DecodeOpaque8(buf, 0);
	}

	public static byte[] DecodeOpaque8(byte[] buf, int minLength) {
		if (buf == null) {
			throw new System.ArgumentException("'buf' cannot be null");
		}
		if (buf.Length < 1) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		short length = ReadUint8(buf, 0);
		if (buf.Length != (length + 1) || length < minLength) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return CopyOfRangeExact(buf, 1, buf.Length);
	}

	public static byte[] DecodeOpaque16(byte[] buf) {
		return DecodeOpaque16(buf, 0);
	}

	public static byte[] DecodeOpaque16(byte[] buf, int minLength) {
		if (buf == null) {
			throw new System.ArgumentException("'buf' cannot be null");
		}
		if (buf.Length < 2) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		int length = ReadUint16(buf, 0);
		if (buf.Length != (length + 2) || length < minLength) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return CopyOfRangeExact(buf, 2, buf.Length);
	}

	public static short DecodeUint8(byte[] buf) {
		if (buf == null) {
			throw new System.ArgumentException("'buf' cannot be null");
		}
		if (buf.Length != 1) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return ReadUint8(buf, 0);
	}

	public static short[] DecodeUint8ArrayWithUint8Length(byte[] buf) {
		if (buf == null) {
			throw new System.ArgumentException("'buf' cannot be null");
		}
		if (buf.Length < 1) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		int count = ReadUint8(buf, 0);
		if (buf.Length != (count + 1)) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		short[] uints = new short[count];
		for (int i = 0; i < count; ++i) {
			uints[i] = ReadUint8(buf, i + 1);
		}
		return uints;
	}

	public static int DecodeUint16(byte[] buf) {
		if (buf == null) {
			throw new System.ArgumentException("'buf' cannot be null");
		}
		if (buf.Length != 2) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return ReadUint16(buf, 0);
	}

	public static int[] DecodeUint16ArrayWithUint8Length(byte[] buf) {
		if (buf == null) {
			throw new System.ArgumentException("'buf' cannot be null");
		}
		int length = ReadUint8(buf, 0);
		if (buf.Length != (length + 1) || (length & 1) != 0) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		int count = length / 2;
		int pos = 1;
		int[] uints = new int[count];
		for (int i = 0; i < count; ++i) {
			uints[i] = ReadUint16(buf, pos);
			pos += 2;
		}
		return uints;
	}

	public static long DecodeUint32(byte[] buf) {
		if (buf == null) {
			throw new System.ArgumentException("'buf' cannot be null");
		}
		if (buf.Length != 4) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return ReadUint32(buf, 0);
	}

	public static byte[] EncodeOpaque8(byte[] buf) {
		CheckUint8(buf.Length);
		return Arrays.Prepend(buf, (byte)buf.Length);
	}

	public static byte[] EncodeOpaque16(byte[] buf) {
		CheckUint16(buf.Length);
		byte[] r = new byte[2 + buf.Length];
		WriteUint16(buf.Length, r, 0);
		JavaSystem.Arraycopy(buf, 0, r, 2, buf.Length);
		return r;
	}

	public static byte[] EncodeOpaque24(byte[] buf) {
		CheckUint24(buf.Length);
		byte[] r = new byte[3 + buf.Length];
		WriteUint24(buf.Length, r, 0);
		JavaSystem.Arraycopy(buf, 0, r, 3, buf.Length);
		return r;
	}

	public static byte[] EncodeUint8(short @uint) {
		CheckUint8(@uint);
		byte[] encoding = new byte[1];
		WriteUint8(@uint, encoding, 0);
		return encoding;
	}

	public static byte[] EncodeUint8ArrayWithUint8Length(short[] uints) {
		byte[] result = new byte[1 + uints.Length];
		WriteUint8ArrayWithUint8Length(uints, result, 0);
		return result;
	}

	public static byte[] EncodeUint16(int @uint) {
		CheckUint16(@uint);
		byte[] encoding = new byte[2];
		WriteUint16(@uint, encoding, 0);
		return encoding;
	}

	public static byte[] EncodeUint16ArrayWithUint8Length(int[] uints) {
		int length = 2 * uints.Length;
		byte[] result = new byte[1 + length];
		WriteUint16ArrayWithUint8Length(uints, result, 0);
		return result;
	}

	public static byte[] EncodeUint16ArrayWithUint16Length(int[] uints) {
		int length = 2 * uints.Length;
		byte[] result = new byte[2 + length];
		WriteUint16ArrayWithUint16Length(uints, result, 0);
		return result;
	}

	public static byte[] EncodeUint24(int @uint) {
		CheckUint24(@uint);
		byte[] encoding = new byte[3];
		WriteUint24(@uint, encoding, 0);
		return encoding;
	}

	public static byte[] EncodeUint32(long @uint) {
		CheckUint32(@uint);
		byte[] encoding = new byte[4];
		WriteUint32(@uint, encoding, 0);
		return encoding;
	}

	public static byte[] EncodeVersion(ProtocolVersion version) {
		return new byte[] { (byte)version.MajorVersion, (byte)version.MinorVersion };
	}

	public static int ReadInt32(byte[] buf, int offset) {
		int n = (sbyte)buf[offset] << 24;
		n |= (buf[++offset] & 0xff) << 16;
		n |= (buf[++offset] & 0xff) << 8;
		n |= (buf[++offset] & 0xff);
		return n;
	}

	public static short ReadUint8(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		int i = input_.Read();
		if (i < 0) {
			throw new System.IO.EndOfStreamException();
		}
		return (short)i;
	}

	public static short ReadUint8(byte[] buf, int offset) {
		return (short)(buf[offset] & 0xff);
	}

	public static int ReadUint16(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		int i1 = input_.Read();
		int i2 = input_.Read();
		if (i2 < 0) {
			throw new System.IO.EndOfStreamException();
		}
		return (i1 << 8) | i2;
	}

	public static int ReadUint16(byte[] buf, int offset) {
		int n = (buf[offset] & 0xff) << 8;
		n |= (buf[++offset] & 0xff);
		return n;
	}

	public static int ReadUint24(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		int i1 = input_.Read();
		int i2 = input_.Read();
		int i3 = input_.Read();
		if (i3 < 0) {
			throw new System.IO.EndOfStreamException();
		}
		return (i1 << 16) | (i2 << 8) | i3;
	}

	public static int ReadUint24(byte[] buf, int offset) {
		int n = (buf[offset] & 0xff) << 16;
		n |= (buf[++offset] & 0xff) << 8;
		n |= (buf[++offset] & 0xff);
		return n;
	}

	public static long ReadUint32(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		int i1 = input_.Read();
		int i2 = input_.Read();
		int i3 = input_.Read();
		int i4 = input_.Read();
		if (i4 < 0) {
			throw new System.IO.EndOfStreamException();
		}
		return ((i1 << 24) | (i2 << 16) | (i3 << 8) | i4) & 0xFFFFFFFFL;
	}

	public static long ReadUint32(byte[] buf, int offset) {
		int n = (buf[offset] & 0xff) << 24;
		n |= (buf[++offset] & 0xff) << 16;
		n |= (buf[++offset] & 0xff) << 8;
		n |= (buf[++offset] & 0xff);
		return n & 0xFFFFFFFFL;
	}

	public static long ReadUint48(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		int hi = ReadUint24(input_);
		int lo = ReadUint24(input_);
		return ((long)(hi & 0xffffffffL) << 24) | (long)(lo & 0xffffffffL);
	}

	public static long ReadUint48(byte[] buf, int offset) {
		int hi = ReadUint24(buf, offset);
		int lo = ReadUint24(buf, offset + 3);
		return ((long)(hi & 0xffffffffL) << 24) | (long)(lo & 0xffffffffL);
	}

	public static long ReadUint64(byte[] buf, int offset) {
		long hi = ReadUint32(buf, offset);
		long lo = ReadUint32(buf, offset + 4);
		return (hi << 32) | lo;
	}

	public static byte[] ReadAllOrNothing(int length, System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		if (length < 1) {
			return EmptyBytes;
		}
		// one byte read on its own tells "stream is empty" (null) from "stream truncated" (EOF)
		int first = input_.Read();
		if (first < 0) {
			return null;
		}
		byte[] rest = Streams.ReadLenBytesFully(input_, length - 1);
		byte[] buf = new byte[length];
		buf[0] = (byte)first;
		JavaSystem.Arraycopy(rest, 0, buf, 1, rest.Length);
		return buf;
	}

	public static byte[] ReadFully(int length, System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		if (length < 1) {
			return EmptyBytes;
		}
		// length comes from the wire: grow the buffer as bytes arrive rather than sizing it up front
		return Streams.ReadLenBytesFully(input_, length);
	}

	public static void ReadFully(byte[] buf, System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		int length = buf.Length;
		if (length > 0 && length != Streams.ReadFully(input_, buf)) {
			throw new System.IO.EndOfStreamException();
		}
	}

	public static byte[] ReadOpaque8(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		short length = ReadUint8(input_);
		return ReadFully(length, input_);
	}

	public static byte[] ReadOpaque8(System.IO.Stream input, int minLength) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		short length = ReadUint8(input_);
		if (length < minLength) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return ReadFully(length, input_);
	}

	public static byte[] ReadOpaque8(System.IO.Stream input, int minLength, int maxLength) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		short length = ReadUint8(input_);
		if (length < minLength || maxLength < length) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return ReadFully(length, input_);
	}

	public static byte[] ReadOpaque16(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		int length = ReadUint16(input_);
		return ReadFully(length, input_);
	}

	public static byte[] ReadOpaque16(System.IO.Stream input, int minLength) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		int length = ReadUint16(input_);
		if (length < minLength) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return ReadFully(length, input_);
	}

	public static byte[] ReadOpaque24(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		int length = ReadUint24(input_);
		return ReadFully(length, input_);
	}

	public static byte[] ReadOpaque24(System.IO.Stream input, int minLength) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		int length = ReadUint24(input_);
		if (length < minLength) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return ReadFully(length, input_);
	}

	public static short[] ReadUint8Array(int count, System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		short[] uints = new short[count];
		for (int i = 0; i < count; ++i) {
			uints[i] = ReadUint8(input_);
		}
		return uints;
	}

	public static short[] ReadUint8ArrayWithUint8Length(System.IO.Stream input, int minLength) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		int length = ReadUint8(input_);
		if (length < minLength) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return ReadUint8Array(length, input_);
	}

	public static int[] ReadUint16Array(int count, System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		int[] uints = new int[count];
		for (int i = 0; i < count; ++i) {
			uints[i] = ReadUint16(input_);
		}
		return uints;
	}

	public static ProtocolVersion ReadVersion(byte[] buf, int offset) {
		return ProtocolVersion.Get(buf[offset] & 0xFF, buf[offset + 1] & 0xFF);
	}

	public static ProtocolVersion ReadVersion(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		int i1 = input_.Read();
		int i2 = input_.Read();
		if (i2 < 0) {
			throw new System.IO.EndOfStreamException();
		}
		return ProtocolVersion.Get(i1, i2);
	}

	public static Asn1Object ReadAsn1Object(byte[] encoding) {
		Asn1InputStream asn1 = new Asn1InputStream(encoding);
		Asn1Object result = asn1.ReadObject();
		if (null == result) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		if (null != asn1.ReadObject()) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return result;
	}

	/* @deprecated Will be removed. Use readASN1Object in combination with requireDEREncoding instead */
	public static Asn1Object ReadDERObject(byte[] encoding) {
		/*
		 * NOTE: The current ASN.1 parsing code can't enforce DER-only parsing, but since DER is
		 * canonical, we can check it by re-encoding the result and comparing to the original.
		 */
		Asn1Object result = ReadAsn1Object(encoding);
		RequireDerEncoding(result, encoding);
		return result;
	}

	public static void RequireDerEncoding(Asn1Encodable asn1, byte[] encoding) {
		/*
		 * NOTE: The current ASN.1 parsing code can't enforce DER-only parsing, but since DER is
		 * canonical, we can check it by re-encoding the result and comparing to the original.
		 */
		byte[] check = asn1.GetEncoded(IAsn1Encoding.DER);
		if (!Arrays.AreEqual(check, encoding)) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
	}

	public static void WriteGmtUnixTime(byte[] buf, int offset) {
		int t = (int)(JavaSystem.CurrentTimeMillis() / 1000L);
		buf[offset] = (byte)(t >>> 24);
		buf[offset + 1] = (byte)(t >>> 16);
		buf[offset + 2] = (byte)(t >>> 8);
		buf[offset + 3] = (byte)t;
	}

	public static void WriteVersion(ProtocolVersion version, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		output_.Write(version.MajorVersion);
		output_.Write(version.MinorVersion);
	}

	public static void WriteVersion(ProtocolVersion version, byte[] buf, int offset) {
		buf[offset] = (byte)version.MajorVersion;
		buf[offset + 1] = (byte)version.MinorVersion;
	}

	public static void AddIfSupported(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> supportedAlgs, TlsCrypto crypto, SignatureAndHashAlgorithm alg) {
		Vector<object> supportedAlgs_ = Org.BouncyCastle.Sharpen.NetCollections.From(supportedAlgs, (Vector<object>)null);
		if (crypto.HasSignatureAndHashAlgorithm(alg)) {
			supportedAlgs_.AddElement(alg);
		}
	}

	public static void AddIfSupported(System.Collections.Generic.IList<System.Int32> supportedGroups, TlsCrypto crypto, int namedGroup) {
		Vector<object> supportedGroups_ = Org.BouncyCastle.Sharpen.NetCollections.From(supportedGroups, (Vector<object>)null);
		if (IsSupportedNamedGroup(crypto, namedGroup)) {
			supportedGroups_.AddElement(Integers.ValueOf(namedGroup));
		}
	}

	public static void AddIfSupported(System.Collections.Generic.IList<System.Int32> supportedGroups, TlsCrypto crypto, int[] namedGroups) {
		Vector<object> supportedGroups_ = Org.BouncyCastle.Sharpen.NetCollections.From(supportedGroups, (Vector<object>)null);
		for (int i = 0; i < namedGroups.Length; ++i) {
			AddIfSupported(Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int32>(supportedGroups_), crypto, namedGroups[i]);
		}
	}

	public static bool AddToSet(Vector<object> s, int i) {
		bool result = !s.Contains(Integers.ValueOf(i));
		if (result) {
			s.Add(Integers.ValueOf(i));
		}
		return result;
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> GetDefaultDssSignatureAlgorithms() {
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(Org.BouncyCastle.Sharpen.NetCollections.From(GetDefaultSignatureAlgorithms(SignatureAlgorithm.dsa), (Vector<object>)null));
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> GetDefaultECDsaSignatureAlgorithms() {
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(Org.BouncyCastle.Sharpen.NetCollections.From(GetDefaultSignatureAlgorithms(SignatureAlgorithm.ecdsa), (Vector<object>)null));
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> GetDefaultRsaSignatureAlgorithms() {
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(Org.BouncyCastle.Sharpen.NetCollections.From(GetDefaultSignatureAlgorithms(SignatureAlgorithm.rsa), (Vector<object>)null));
	}

	public static SignatureAndHashAlgorithm GetDefaultSignatureAlgorithm(short signatureAlgorithm) {
		/*
		 * RFC 5246 7.4.1.4.1. If the client does not send the signature_algorithms extension,
		 * the server MUST do the following:
		 *
		 * - If the negotiated key exchange algorithm is one of (RSA, DHE_RSA, DH_RSA, RSA_PSK,
		 * ECDH_RSA, ECDHE_RSA), behave as if client had sent the value {sha1,rsa}.
		 *
		 * - If the negotiated key exchange algorithm is one of (DHE_DSS, DH_DSS), behave as if
		 * the client had sent the value {sha1,dsa}.
		 *
		 * - If the negotiated key exchange algorithm is one of (ECDH_ECDSA, ECDHE_ECDSA),
		 * behave as if the client had sent value {sha1,ecdsa}.
		 */
		switch (signatureAlgorithm) {
		case SignatureAlgorithm.dsa:
		case SignatureAlgorithm.ecdsa:
		case SignatureAlgorithm.rsa:
			return SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha1, signatureAlgorithm);
		default:
			return null;
		}
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> GetDefaultSignatureAlgorithms(short signatureAlgorithm) {
		SignatureAndHashAlgorithm sigAndHashAlg = GetDefaultSignatureAlgorithm(signatureAlgorithm);
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(null == sigAndHashAlg ? new Vector<object>() : VectorOfSingle(sigAndHashAlg));
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> GetDefaultSupportedSignatureAlgorithms(TlsContext context) {
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(Org.BouncyCastle.Sharpen.NetCollections.From(GetSupportedSignatureAlgorithms(context, Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(DEFAULT_SUPPORTED_SIG_ALGS)), (Vector<object>)null));
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> GetSupportedSignatureAlgorithms(TlsContext context, System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> candidates) {
		Vector<object> candidates_ = Org.BouncyCastle.Sharpen.NetCollections.From(candidates, (Vector<object>)null);
		TlsCrypto crypto = context.Crypto;
		int count = candidates_.Size();
		Vector<object> result = new Vector<object>(count);
		for (int i = 0; i < count; ++i) {
			AddIfSupported(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(result), crypto, (SignatureAndHashAlgorithm)candidates_.ElementAt(i));
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(result);
	}

	/*
	 * @deprecated Will be removed
	 */
	public static SignatureAndHashAlgorithm GetSignatureAndHashAlgorithm(TlsContext context, TlsCredentialedSigner signerCredentials) {
		return GetSignatureAndHashAlgorithm(context.ServerVersion, signerCredentials);
	}

	internal static SignatureAndHashAlgorithm GetSignatureAndHashAlgorithm(ProtocolVersion negotiatedVersion, TlsCredentialedSigner credentialedSigner) {
		SignatureAndHashAlgorithm signatureAndHashAlgorithm = null;
		if (IsSignatureAlgorithmsExtensionAllowed(negotiatedVersion)) {
			signatureAndHashAlgorithm = credentialedSigner.SignatureAndHashAlgorithm;
			if (signatureAndHashAlgorithm == null) {
				/*
				 * RFC 5246 4.7. digitally-signed element needs SignatureAndHashAlgorithm from TLS 1.2
				 */
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
		}
		return signatureAndHashAlgorithm;
	}

	public static byte[] GetExtensionData(Hashtable<object, object> extensions, int? extensionType) {
		return extensions == null ? null : (byte[])extensions.Get(extensionType);
	}

	public static bool HasExtension(Hashtable<object, object> extensions, int? extensionType) {
		return extensions != null && extensions.ContainsKey(extensionType);
	}

	public static bool HasExpectedEmptyExtensionData(Hashtable<object, object> extensions, int? extensionType, short alertDescription) {
		byte[] extension_data = GetExtensionData(extensions, extensionType);
		if (extension_data == null) {
			return false;
		}
		if (extension_data.Length != 0) {
			throw new TlsFatalAlert(alertDescription);
		}
		return true;
	}

	public static TlsSession ImportSession(byte[] sessionID, SessionParameters sessionParameters) {
		return new TlsSessionImpl(sessionID, sessionParameters);
	}

	internal static bool IsExtendedMasterSecretOptional(ProtocolVersion protocolVersion) {
		ProtocolVersion tlsVersion = protocolVersion.GetEquivalentTlsVersion();
		return ProtocolVersion.TLSv12.Equals(tlsVersion) || ProtocolVersion.TLSv11.Equals(tlsVersion) || ProtocolVersion.TLSv10.Equals(tlsVersion);
	}

	internal static bool IsExtendedMasterSecretOptional(ProtocolVersion[] protocolVersions) {
		if (protocolVersions != null) {
			for (int i = 0; i < protocolVersions.Length; ++i) {
				if (IsExtendedMasterSecretOptional(protocolVersions[i])) {
					return true;
				}
			}
		}
		return false;
	}

	public static bool IsNullOrContainsNull(object[] array) {
		if (null == array) {
			return true;
		}
		int count = array.Length;
		for (int i = 0; i < count; ++i) {
			if (null == array[i]) {
				return true;
			}
		}
		return false;
	}

	public static bool IsNullOrEmpty(byte[] array) {
		return null == array || array.Length < 1;
	}

	public static bool IsNullOrEmpty(short[] array) {
		return null == array || array.Length < 1;
	}

	public static bool IsNullOrEmpty(int[] array) {
		return null == array || array.Length < 1;
	}

	public static bool IsNullOrEmpty(object[] array) {
		return null == array || array.Length < 1;
	}

	public static bool IsNullOrEmpty(string s) {
		return null == s || s.Length < 1;
	}

	public static bool IsNullOrEmpty(Vector<object> v) {
		return null == v || v.IsEmpty();
	}

	public static bool IsSignatureAlgorithmsExtensionAllowed(ProtocolVersion version) {
		return null != version && ProtocolVersion.TLSv12.IsEqualOrEarlierVersionOf(version.GetEquivalentTlsVersion());
	}

	public static short GetLegacyClientCertType(short signatureAlgorithm) {
		switch (signatureAlgorithm) {
		case SignatureAlgorithm.rsa:
			return ClientCertificateType.rsa_sign;
		case SignatureAlgorithm.dsa:
			return ClientCertificateType.dss_sign;
		case SignatureAlgorithm.ecdsa:
			return ClientCertificateType.ecdsa_sign;
		default:
			return unchecked((short)(-1));
		}
	}

	public static short GetLegacySignatureAlgorithmClient(short clientCertificateType) {
		switch (clientCertificateType) {
		case ClientCertificateType.dss_sign:
			return SignatureAlgorithm.dsa;
		case ClientCertificateType.ecdsa_sign:
			return SignatureAlgorithm.ecdsa;
		case ClientCertificateType.rsa_sign:
			return SignatureAlgorithm.rsa;
		default:
			return unchecked((short)(-1));
		}
	}

	public static short GetLegacySignatureAlgorithmClientCert(short clientCertificateType) {
		switch (clientCertificateType) {
		case ClientCertificateType.dss_sign:
		case ClientCertificateType.dss_fixed_dh:
			return SignatureAlgorithm.dsa;
		case ClientCertificateType.ecdsa_sign:
		case ClientCertificateType.ecdsa_fixed_ecdh:
			return SignatureAlgorithm.ecdsa;
		case ClientCertificateType.rsa_sign:
		case ClientCertificateType.rsa_fixed_dh:
		case ClientCertificateType.rsa_fixed_ecdh:
			return SignatureAlgorithm.rsa;
		default:
			return unchecked((short)(-1));
		}
	}

	public static short GetLegacySignatureAlgorithmServer(int keyExchangeAlgorithm) {
		switch (keyExchangeAlgorithm) {
		case KeyExchangeAlgorithm.DHE_DSS:
		case KeyExchangeAlgorithm.SRP_DSS:
			return SignatureAlgorithm.dsa;
		case KeyExchangeAlgorithm.ECDHE_ECDSA:
			return SignatureAlgorithm.ecdsa;
		case KeyExchangeAlgorithm.DHE_RSA:
		case KeyExchangeAlgorithm.ECDHE_RSA:
		case KeyExchangeAlgorithm.SRP_RSA:
			return SignatureAlgorithm.rsa;
		default:
			return unchecked((short)(-1));
		}
	}

	public static short GetLegacySignatureAlgorithmServerCert(int keyExchangeAlgorithm) {
		switch (keyExchangeAlgorithm) {
		case KeyExchangeAlgorithm.DH_DSS:
		case KeyExchangeAlgorithm.DHE_DSS:
		case KeyExchangeAlgorithm.SRP_DSS:
			return SignatureAlgorithm.dsa;
		case KeyExchangeAlgorithm.ECDH_ECDSA:
		case KeyExchangeAlgorithm.ECDHE_ECDSA:
			return SignatureAlgorithm.ecdsa;
		case KeyExchangeAlgorithm.DH_RSA:
		case KeyExchangeAlgorithm.DHE_RSA:
		case KeyExchangeAlgorithm.ECDH_RSA:
		case KeyExchangeAlgorithm.ECDHE_RSA:
		case KeyExchangeAlgorithm.RSA:
		case KeyExchangeAlgorithm.RSA_PSK:
		case KeyExchangeAlgorithm.SRP_RSA:
			return SignatureAlgorithm.rsa;
		default:
			return unchecked((short)(-1));
		}
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> GetLegacySupportedSignatureAlgorithms() {
		Vector<object> result = new Vector<object>(3);
		result.Add(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha1, SignatureAlgorithm.dsa));
		result.Add(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha1, SignatureAlgorithm.ecdsa));
		result.Add(SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha1, SignatureAlgorithm.rsa));
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(result);
	}

	public static void EncodeSupportedSignatureAlgorithms(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> supportedSignatureAlgorithms, System.IO.Stream output) {
		Vector<object> supportedSignatureAlgorithms_ = Org.BouncyCastle.Sharpen.NetCollections.From(supportedSignatureAlgorithms, (Vector<object>)null);
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		if (supportedSignatureAlgorithms_ == null || supportedSignatureAlgorithms_.Size() < 1 || supportedSignatureAlgorithms_.Size() >= (1 << 15)) {
			throw new System.ArgumentException("'supportedSignatureAlgorithms' must have length from 1 to (2^15 - 1)");
		}
		// supported_signature_algorithms
		int length = 2 * supportedSignatureAlgorithms_.Size();
		CheckUint16(length);
		WriteUint16(length, output_);
		for (int i = 0; i < supportedSignatureAlgorithms_.Size(); ++i) {
			SignatureAndHashAlgorithm entry = (SignatureAndHashAlgorithm)supportedSignatureAlgorithms_.ElementAt(i);
			if (entry.Signature == SignatureAlgorithm.anonymous) {
				/*
				 * RFC 5246 7.4.1.4.1 The "anonymous" value is meaningless in this context but used
				 * in Section 7.4.3. It MUST NOT appear in this extension.
				 */
				throw new System.ArgumentException("SignatureAlgorithm.anonymous MUST NOT appear in the signature_algorithms extension");
			}
			entry.Encode(output_);
		}
	}

	public static System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> ParseSupportedSignatureAlgorithms(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		// supported_signature_algorithms
		int length = ReadUint16(input_);
		if (length < 2 || (length & 1) != 0) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		int count = length / 2;
		Vector<object> supportedSignatureAlgorithms = new Vector<object>(count);
		for (int i = 0; i < count; ++i) {
			SignatureAndHashAlgorithm sigAndHashAlg = SignatureAndHashAlgorithm.Parse(input_);
			if (SignatureAlgorithm.anonymous != sigAndHashAlg.Signature) {
				supportedSignatureAlgorithms.AddElement(sigAndHashAlg);
			}
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSignatureAlgorithms);
	}

	internal static void Verify12SignatureAlgorithm(SignatureAndHashAlgorithm signatureAlgorithm, short alertDescription) {
		if (signatureAlgorithm != null) {
			int signatureScheme = SignatureScheme.From(signatureAlgorithm);
			// TODO In future there might be more cases, so we'd need a more general method.
			if (SignatureScheme.isMLDsa(signatureScheme) || SignatureScheme.IsSlhDsa(signatureScheme)) {
				throw new TlsFatalAlert(alertDescription);
			}
		}
	}

	/*
	 * @deprecated Will be removed.
	 */
	public static void VerifySupportedSignatureAlgorithm(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> supportedSignatureAlgorithms, SignatureAndHashAlgorithm signatureAlgorithm) {
		Vector<object> supportedSignatureAlgorithms_ = Org.BouncyCastle.Sharpen.NetCollections.From(supportedSignatureAlgorithms, (Vector<object>)null);
		VerifySupportedSignatureAlgorithm(supportedSignatureAlgorithms_, signatureAlgorithm, AlertDescription.illegal_parameter);
	}

	internal static void VerifySupportedSignatureAlgorithm(Vector<object> supportedSignatureAlgorithms, SignatureAndHashAlgorithm signatureAlgorithm, short alertDescription) {
		if (supportedSignatureAlgorithms == null || supportedSignatureAlgorithms.Size() < 1 || supportedSignatureAlgorithms.Size() >= (1 << 15)) {
			throw new System.ArgumentException("'supportedSignatureAlgorithms' must have length from 1 to (2^15 - 1)");
		}
		if (signatureAlgorithm == null) {
			throw new System.ArgumentException("'signatureAlgorithm' cannot be null");
		}
		if (signatureAlgorithm.Signature == SignatureAlgorithm.anonymous || !ContainsSignatureAlgorithm(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSignatureAlgorithms), signatureAlgorithm)) {
			throw new TlsFatalAlert(alertDescription);
		}
	}

	public static bool ContainsSignatureAlgorithm(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> supportedSignatureAlgorithms, SignatureAndHashAlgorithm signatureAlgorithm) {
		Vector<object> supportedSignatureAlgorithms_ = Org.BouncyCastle.Sharpen.NetCollections.From(supportedSignatureAlgorithms, (Vector<object>)null);
		for (int i = 0; i < supportedSignatureAlgorithms_.Size(); ++i) {
			SignatureAndHashAlgorithm entry = (SignatureAndHashAlgorithm)supportedSignatureAlgorithms_.ElementAt(i);
			if (entry.Equals(signatureAlgorithm)) {
				return true;
			}
		}
		return false;
	}

	public static bool ContainsAnySignatureAlgorithm(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> supportedSignatureAlgorithms, short signatureAlgorithm) {
		Vector<object> supportedSignatureAlgorithms_ = Org.BouncyCastle.Sharpen.NetCollections.From(supportedSignatureAlgorithms, (Vector<object>)null);
		for (int i = 0; i < supportedSignatureAlgorithms_.Size(); ++i) {
			SignatureAndHashAlgorithm entry = (SignatureAndHashAlgorithm)supportedSignatureAlgorithms_.ElementAt(i);
			if (entry.Signature == signatureAlgorithm) {
				return true;
			}
		}
		return false;
	}

	public static TlsSecret Prf(SecurityParameters securityParameters, TlsSecret secret, string asciiLabel, byte[] seed, int length) {
		return secret.DeriveUsingPrf(securityParameters.GetPRFAlgorithm(), asciiLabel, seed, length);
	}

	/*
	 * @deprecated Use {@link #PRF(SecurityParameters, TlsSecret, String, byte[], int)} instead.
	 */
	public static TlsSecret Prf(TlsContext context, TlsSecret secret, string asciiLabel, byte[] seed, int length) {
		return Prf(context.GetSecurityParametersHandshake(), secret, asciiLabel, seed, length);
	}

	public static byte[] Clone(byte[] data) {
		return null == data ? (byte[])(null) : data.Length == 0 ? EmptyBytes : (byte[])((byte[])data.Clone());
	}

	public static string[] Clone(string[] s) {
		return null == s ? (string[])(null) : s.Length < 1 ? EmptyStrings : (string[])((string[])s.Clone());
	}

	public static bool ConstantTimeAreEqual(int len, byte[] a, int aOff, byte[] b, int bOff) {
		int d = 0;
		for (int i = 0; i < len; ++i) {
			d |= ((sbyte)a[aOff + i] ^ (sbyte)b[bOff + i]);
		}
		return 0 == d;
	}

	public static byte[] CopyOfRangeExact(byte[] original, int from, int to) {
		int newLength = to - from;
		byte[] copy = new byte[newLength];
		JavaSystem.Arraycopy(original, from, copy, 0, newLength);
		return copy;
	}

	internal static byte[] Concat(byte[] a, byte[] b) {
		byte[] c = new byte[a.Length + b.Length];
		JavaSystem.Arraycopy(a, 0, c, 0, a.Length);
		JavaSystem.Arraycopy(b, 0, c, a.Length, b.Length);
		return c;
	}

	internal static byte[] CalculateEndPointHash(TlsContext context, TlsCertificate certificate, byte[] enc) {
		return CalculateEndPointHash(context, certificate, enc, 0, enc.Length);
	}

	internal static byte[] CalculateEndPointHash(TlsContext context, TlsCertificate certificate, byte[] enc, int encOff, int encLen) {
		short hashAlgorithm = HashAlgorithm.none;
		string sigAlgOID = certificate.SigAlgOid;
		if (sigAlgOID != null) {
			if (PkcsObjectIdentifiers.IdRsassaPss.Id.Equals(sigAlgOID)) {
				RsassapsSparams pssParams = RsassapsSparams.GetInstance(certificate.GetSigAlgParams());
				if (null != pssParams) {
					DerObjectIdentifier hashOID = pssParams.GetHashAlgorithm().Algorithm;
					if (NistObjectIdentifiers.IdSha256.Equals(hashOID)) {
						hashAlgorithm = HashAlgorithm.sha256;
					}
					else if (NistObjectIdentifiers.IdSha384.Equals(hashOID)) {
						hashAlgorithm = HashAlgorithm.sha384;
					}
					else if (NistObjectIdentifiers.IdSha512.Equals(hashOID)) {
						hashAlgorithm = HashAlgorithm.sha512;
					}
				}
			}
			else {
				SignatureAndHashAlgorithm sigAndHashAlg = (SignatureAndHashAlgorithm)CERT_SIG_ALG_OIDS.Get(sigAlgOID);
				if (sigAndHashAlg != null) {
					hashAlgorithm = sigAndHashAlg.Hash;
				}
			}
		}
		switch (hashAlgorithm) {
		case HashAlgorithm.Intrinsic:
			hashAlgorithm = HashAlgorithm.none;
			break;
		case HashAlgorithm.md5:
		case HashAlgorithm.sha1:
			hashAlgorithm = HashAlgorithm.sha256;
			break;
		}
		if (HashAlgorithm.none != hashAlgorithm) {
			TlsHash hash = CreateHash(context.Crypto, hashAlgorithm);
			if (hash != null) {
				hash.Update(enc, encOff, encLen);
				return hash.CalculateHash();
			}
		}
		return EmptyBytes;
	}

	public static byte[] CalculateExporterSeed(SecurityParameters securityParameters, byte[] context) {
		byte[] cr = securityParameters.ClientRandom;
		byte[] sr = securityParameters.ServerRandom;
		if (null == context) {
			return Arrays.Concatenate(cr, sr);
		}
		if (!IsValidUint16(context.Length)) {
			throw new System.ArgumentException("'context' must have length less than 2^16 (or be null)");
		}
		byte[] contextLength = new byte[2];
		WriteUint16(context.Length, contextLength, 0);
		return Arrays.Concatenate(cr, sr, contextLength, context);
	}

	private static byte[] CalculateFinishedHMAC(SecurityParameters securityParameters, TlsSecret baseKey, byte[] transcriptHash) {
		int prfCryptoHashAlgorithm = securityParameters.PrfCryptoHashAlgorithm;
		int prfHashLength = securityParameters.PrfHashLength;
		bool isDTLS = IsDTLS(securityParameters);
		return CalculateFinishedHMAC(prfCryptoHashAlgorithm, prfHashLength, baseKey, transcriptHash, isDTLS);
	}

	private static byte[] CalculateFinishedHMAC(int prfCryptoHashAlgorithm, int prfHashLength, TlsSecret baseKey, byte[] transcriptHash, bool isDTLS) {
		TlsSecret finishedKey = TlsCryptoUtilities.HkdfExpandLabel(baseKey, prfCryptoHashAlgorithm, "finished", EmptyBytes, prfHashLength, isDTLS);
		try {
			return finishedKey.CalculateHmac(prfCryptoHashAlgorithm, transcriptHash, 0, transcriptHash.Length);
		}
		finally {
			finishedKey.Destroy();
		}
	}

	internal static TlsSecret CalculateMasterSecret(TlsContext context, TlsSecret preMasterSecret) {
		SecurityParameters sp = context.GetSecurityParametersHandshake();
		string asciiLabel;
		byte[] seed;
		if (sp.IsExtendedMasterSecret) {
			asciiLabel = ExporterLabel.extended_master_secret;
			seed = sp.SessionHash;
		}
		else {
			asciiLabel = ExporterLabel.master_secret;
			seed = Concat(sp.ClientRandom, sp.ServerRandom);
		}
		return Prf(sp, preMasterSecret, asciiLabel, seed, 48);
	}

	internal static byte[] CalculatePSKBinder(TlsCrypto crypto, bool isExternalPSK, int pskCryptoHashAlgorithm, TlsSecret earlySecret, byte[] transcriptHash, bool isDTLS) {
		int prfHashLength = TlsCryptoUtilities.GetHashOutputSize(pskCryptoHashAlgorithm);
		string label = isExternalPSK ? "ext binder" : "res binder";
		byte[] emptyTranscriptHash = crypto.CreateHash(pskCryptoHashAlgorithm).CalculateHash();
		TlsSecret binderKey = DeriveSecret(pskCryptoHashAlgorithm, prfHashLength, earlySecret, label, emptyTranscriptHash, isDTLS);
		try {
			return CalculateFinishedHMAC(pskCryptoHashAlgorithm, prfHashLength, binderKey, transcriptHash, isDTLS);
		}
		finally {
			binderKey.Destroy();
		}
	}

	internal static byte[] CalculateVerifyData(TlsContext context, TlsHandshakeHash handshakeHash, bool isServer) {
		SecurityParameters securityParameters = context.GetSecurityParametersHandshake();
		ProtocolVersion negotiatedVersion = securityParameters.NegotiatedVersion;
		if (IsTlsV13(negotiatedVersion)) {
			TlsSecret baseKey = isServer ? securityParameters.BaseKeyServer : securityParameters.BaseKeyClient;
			byte[] transcriptHash = GetCurrentPRFHash(handshakeHash);
			return CalculateFinishedHMAC(securityParameters, baseKey, transcriptHash);
		}
		if (negotiatedVersion.IsSsl) {
			return Ssl3Utilities.CalculateVerifyData(handshakeHash, isServer);
		}
		string asciiLabel = isServer ? ExporterLabel.server_finished : ExporterLabel.client_finished;
		byte[] prfHash = GetCurrentPRFHash(handshakeHash);
		TlsSecret master_secret = securityParameters.MasterSecret;
		int verify_data_length = securityParameters.VerifyDataLength;
		return Prf(securityParameters, master_secret, asciiLabel, prfHash, verify_data_length).Extract();
	}

	internal static void Establish13PhaseSecrets(TlsContext context, TlsSecret pskEarlySecret, TlsSecret sharedSecret) {
		TlsCrypto crypto = context.Crypto;
		SecurityParameters securityParameters = context.GetSecurityParametersHandshake();
		int cryptoHashAlgorithm = securityParameters.PrfCryptoHashAlgorithm;
		TlsSecret zeros = crypto.HkdfInit(cryptoHashAlgorithm);
		byte[] emptyTranscriptHash = crypto.CreateHash(cryptoHashAlgorithm).CalculateHash();
		TlsSecret earlySecret = pskEarlySecret;
		if (null == earlySecret) {
			earlySecret = crypto.HkdfInit(cryptoHashAlgorithm).HkdfExtract(cryptoHashAlgorithm, zeros);
		}
		if (null == sharedSecret) {
			sharedSecret = zeros;
		}
		TlsSecret handshakeSecret = DeriveSecret(securityParameters, earlySecret, "derived", emptyTranscriptHash).HkdfExtract(cryptoHashAlgorithm, sharedSecret);
		if (sharedSecret != zeros) {
			sharedSecret.Destroy();
		}
		TlsSecret masterSecret = DeriveSecret(securityParameters, handshakeSecret, "derived", emptyTranscriptHash).HkdfExtract(cryptoHashAlgorithm, zeros);
		securityParameters.earlySecret = earlySecret;
		securityParameters.handshakeSecret = handshakeSecret;
		securityParameters.masterSecret = masterSecret;
	}

	private static void Establish13TrafficSecrets(TlsContext context, byte[] transcriptHash, TlsSecret phaseSecret, string clientLabel, string serverLabel, RecordStream recordStream) {
		SecurityParameters securityParameters = context.GetSecurityParametersHandshake();
		securityParameters.trafficSecretClient = DeriveSecret(securityParameters, phaseSecret, clientLabel, transcriptHash);
		KeyLog.Log13Secret(context, clientLabel, securityParameters.trafficSecretClient);
		if (null != serverLabel) {
			securityParameters.trafficSecretServer = DeriveSecret(securityParameters, phaseSecret, serverLabel, transcriptHash);
			KeyLog.Log13Secret(context, serverLabel, securityParameters.trafficSecretServer);
		}
		// TODO[tls13] Early data (client->server only)
		/*
		 * NOTE: DTLS 1.3 has no RecordStream; the DTLS protocol classes pass null here and install the
		 * cipher themselves via DTLSRecordLayer.initPendingEpoch (RFC 9147 6.1 epochs).
		 */
		if (null != recordStream) {
			recordStream.SetPendingCipher(InitCipher(context));
		}
	}

	internal static void Establish13PhaseApplication(TlsContext context, byte[] serverFinishedTranscriptHash, RecordStream recordStream) {
		SecurityParameters securityParameters = context.GetSecurityParametersHandshake();
		TlsSecret phaseSecret = securityParameters.MasterSecret;
		Establish13TrafficSecrets(context, serverFinishedTranscriptHash, phaseSecret, "c ap traffic", "s ap traffic", recordStream);
		securityParameters.exporterMasterSecret = DeriveSecret(securityParameters, phaseSecret, "exp master", serverFinishedTranscriptHash);
		KeyLog.Log13Secret(context, "exp master", securityParameters.exporterMasterSecret);
	}

	internal static void Establish13PhaseEarly(TlsContext context, byte[] clientHelloTranscriptHash, RecordStream recordStream) {
		SecurityParameters securityParameters = context.GetSecurityParametersHandshake();
		TlsSecret phaseSecret = securityParameters.EarlySecret;
		// TODO[tls13] binder_key
		// TODO[tls13] Early data (client->server only)
		if (null != recordStream) {
			Establish13TrafficSecrets(context, clientHelloTranscriptHash, phaseSecret, "c e traffic", null, recordStream);
		}
		securityParameters.earlyExporterMasterSecret = DeriveSecret(securityParameters, phaseSecret, "e exp master", clientHelloTranscriptHash);
		KeyLog.Log13Secret(context, "e exp master", securityParameters.earlyExporterMasterSecret);
	}

	internal static void Establish13PhaseHandshake(TlsContext context, byte[] serverHelloTranscriptHash, RecordStream recordStream) {
		SecurityParameters securityParameters = context.GetSecurityParametersHandshake();
		TlsSecret phaseSecret = securityParameters.HandshakeSecret;
		Establish13TrafficSecrets(context, serverHelloTranscriptHash, phaseSecret, "c hs traffic", "s hs traffic", recordStream);
		securityParameters.baseKeyClient = securityParameters.TrafficSecretClient;
		securityParameters.baseKeyServer = securityParameters.TrafficSecretServer;
	}

	internal static void Update13TrafficSecretLocal(TlsContext context) {
		Update13TrafficSecret(context, context.IsServer);
	}

	internal static void Update13TrafficSecretPeer(TlsContext context) {
		Update13TrafficSecret(context, !context.IsServer);
	}

	private static void Update13TrafficSecret(TlsContext context, bool forServer) {
		SecurityParameters securityParameters = context.GetSecurityParametersConnection();
		TlsSecret current;
		if (forServer) {
			current = securityParameters.TrafficSecretServer;
			securityParameters.trafficSecretServer = Update13TrafficSecret(securityParameters, current);
		}
		else {
			current = securityParameters.TrafficSecretClient;
			securityParameters.trafficSecretClient = Update13TrafficSecret(securityParameters, current);
		}
		if (null != current) {
			current.Destroy();
		}
	}

	private static TlsSecret Update13TrafficSecret(SecurityParameters securityParameters, TlsSecret secret) {
		return TlsCryptoUtilities.HkdfExpandLabel(secret, securityParameters.PrfCryptoHashAlgorithm, "traffic upd", EmptyBytes, securityParameters.PrfHashLength, IsDTLS(securityParameters));
	}

	/*
	 * Whether the (D)TLS 1.3 key schedule for these security parameters uses the DTLS 1.3 label prefix (RFC 9147
	 * 5.9), i.e. whether the negotiated version is a DTLS version.
	 */
	private static bool IsDTLS(SecurityParameters securityParameters) {
		ProtocolVersion negotiatedVersion = securityParameters.NegotiatedVersion;
		if (null == negotiatedVersion) {
			throw new System.InvalidOperationException("(D)TLS 1.3 key derivation before the version is negotiated");
		}
		return negotiatedVersion.IsDtls;
	}

	public static DerObjectIdentifier GetOidForHashAlgorithm(short hashAlgorithm) {
		switch (hashAlgorithm) {
		case HashAlgorithm.md5:
			return PkcsObjectIdentifiers.MD5;
		case HashAlgorithm.sha1:
			return X509ObjectIdentifiers.IdSha1;
		case HashAlgorithm.sha224:
			return NistObjectIdentifiers.IdSha224;
		case HashAlgorithm.sha256:
			return NistObjectIdentifiers.IdSha256;
		case HashAlgorithm.sha384:
			return NistObjectIdentifiers.IdSha384;
		case HashAlgorithm.sha512:
			return NistObjectIdentifiers.IdSha512;
		default:
			throw new System.ArgumentException("invalid HashAlgorithm: " + HashAlgorithm.GetText(hashAlgorithm));
		}
	}

	internal static int GetPRFAlgorithm(SecurityParameters securityParameters, int cipherSuite) {
		ProtocolVersion negotiatedVersion = securityParameters.NegotiatedVersion;
		bool isTLSv13 = IsTlsV13(negotiatedVersion);
		bool isTLSv12Exactly = !isTLSv13 && IsTlsV12(negotiatedVersion);
		bool isSSL = negotiatedVersion.IsSsl;
		switch (cipherSuite) {
		case CipherSuite.TLS_AES_128_CCM_SHA256:
		case CipherSuite.TLS_AES_128_CCM_8_SHA256:
		case CipherSuite.TLS_AES_128_GCM_SHA256:
		case CipherSuite.TLS_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_SHA256_SHA256:
			{
				if (isTLSv13) {
					return PrfAlgorithm.tls13_hkdf_sha256;
				}
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
		case CipherSuite.TLS_AES_256_GCM_SHA384:
		case CipherSuite.TLS_SHA384_SHA384:
			{
				if (isTLSv13) {
					return PrfAlgorithm.tls13_hkdf_sha384;
				}
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
		case CipherSuite.TLS_SM4_CCM_SM3:
		case CipherSuite.TLS_SM4_GCM_SM3:
			{
				if (isTLSv13) {
					return PrfAlgorithm.tls13_hkdf_sm3;
				}
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
		case CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CCM:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CCM:
		case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_PSK_DHE_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_PSK_DHE_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_PSK_WITH_AES_128_CCM:
		case CipherSuite.TLS_PSK_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_PSK_WITH_AES_256_CCM:
		case CipherSuite.TLS_PSK_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_PSK_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_AES_128_CCM:
		case CipherSuite.TLS_RSA_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_AES_256_CCM:
		case CipherSuite.TLS_RSA_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_NULL_SHA256:
			{
				if (isTLSv12Exactly) {
					return PrfAlgorithm.tls_prf_sha256;
				}
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
		case CipherSuite.TLS_DH_anon_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DH_anon_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DH_anon_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_PSK_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384:
			{
				if (isTLSv12Exactly) {
					return PrfAlgorithm.tls_prf_sha384;
				}
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
		case CipherSuite.TLS_GOSTR341112_256_WITH_28147_CNT_IMIT:
		case CipherSuite.TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC:
		case CipherSuite.TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC:
			{
				if (isTLSv12Exactly) {
					return PrfAlgorithm.tls_prf_gostr3411_2012_256;
				}
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
		case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA384:
		case CipherSuite.TLS_PSK_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_PSK_WITH_NULL_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA384:
			{
				if (isTLSv13) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter);
				}
				if (isTLSv12Exactly) {
					return PrfAlgorithm.tls_prf_sha384;
				}
				if (isSSL) {
					return PrfAlgorithm.ssl_prf_legacy;
				}
				return PrfAlgorithm.tls_prf_legacy;
			}
		default:
			{
				if (isTLSv13) {
					throw new TlsFatalAlert(AlertDescription.illegal_parameter);
				}
				if (isTLSv12Exactly) {
					return PrfAlgorithm.tls_prf_sha256;
				}
				if (isSSL) {
					return PrfAlgorithm.ssl_prf_legacy;
				}
				return PrfAlgorithm.tls_prf_legacy;
			}
		}
	}

	internal static int GetPRFAlgorithm13(int cipherSuite) {
		// NOTE: getPRFAlgorithms13 relies on the number of distinct return values
		switch (cipherSuite) {
		case CipherSuite.TLS_AES_128_CCM_SHA256:
		case CipherSuite.TLS_AES_128_CCM_8_SHA256:
		case CipherSuite.TLS_AES_128_GCM_SHA256:
		case CipherSuite.TLS_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_SHA256_SHA256:
			return PrfAlgorithm.tls13_hkdf_sha256;
		case CipherSuite.TLS_AES_256_GCM_SHA384:
		case CipherSuite.TLS_SHA384_SHA384:
			return PrfAlgorithm.tls13_hkdf_sha384;
		case CipherSuite.TLS_SM4_CCM_SM3:
		case CipherSuite.TLS_SM4_GCM_SM3:
			return PrfAlgorithm.tls13_hkdf_sm3;
		default:
			return -1;
		}
	}

	internal static int[] GetPRFAlgorithms13(int[] cipherSuites) {
		int[] result = new int[JavaMath.Min(3, cipherSuites.Length)];
		int count = 0;
		for (int i = 0; i < cipherSuites.Length; ++i) {
			int prfAlgorithm = GetPRFAlgorithm13(cipherSuites[i]);
			if (prfAlgorithm >= 0 && !Arrays.Contains(result, prfAlgorithm)) {
				result[count++] = prfAlgorithm;
			}
		}
		return Truncate(result, count);
	}

	internal static byte[] CalculateSignatureHash(TlsContext context, SignatureAndHashAlgorithm algorithm, DigestInputBuffer buf) {
		TlsCrypto crypto = context.Crypto;
		TlsHash h = algorithm == null ? new CombinedHash(crypto) : CreateHash(crypto, algorithm);
		SecurityParameters sp = context.GetSecurityParametersHandshake();
		// NOTE: The implicit copy here is intended (and important)
		byte[] randoms = Arrays.Concatenate(sp.ClientRandom, sp.ServerRandom);
		h.Update(randoms, 0, randoms.Length);
		buf.UpdateDigest(h);
		return h.CalculateHash();
	}

	internal static void SendSignatureInput(TlsContext context, DigestInputBuffer buf, OutputStream output) {
		SecurityParameters sp = context.GetSecurityParametersHandshake();
		// NOTE: The implicit copy here is intended (and important)
		byte[] randoms = Arrays.Concatenate(sp.ClientRandom, sp.ServerRandom);
		output.Write(randoms);
		buf.CopyInputTo(output);
		output.Close();
	}

	internal static DigitallySigned GenerateCertificateVerifyClient(TlsClientContext clientContext, TlsCredentialedSigner clientAuthSigner, SignatureAndHashAlgorithm clientAuthAlgorithm, TlsStreamSigner clientAuthStreamSigner, TlsHandshakeHash handshakeHash) {
		SecurityParameters securityParameters = clientContext.GetSecurityParametersHandshake();
		if (IsTlsV13(securityParameters.NegotiatedVersion)) {
			// Should be using generate13CertificateVerify instead
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		byte[] signature;
		if (clientAuthStreamSigner != null) {
			handshakeHash.CopyBufferTo(clientAuthStreamSigner.GetOutputStream());
			signature = clientAuthStreamSigner.GetSignature();
		}
		else {
			byte[] hash;
			if (clientAuthAlgorithm == null) {
				hash = securityParameters.SessionHash;
			}
			else {
				hash = handshakeHash.GetFinalHash(SignatureScheme.GetCryptoHashAlgorithm(clientAuthAlgorithm));
			}
			signature = clientAuthSigner.GenerateRawSignature(hash);
		}
		return new DigitallySigned(clientAuthAlgorithm, signature);
	}

	internal static DigitallySigned Generate13CertificateVerify(TlsContext context, TlsCredentialedSigner credentialedSigner, TlsHandshakeHash handshakeHash) {
		SignatureAndHashAlgorithm signatureAndHashAlgorithm = credentialedSigner.SignatureAndHashAlgorithm;
		if (null == signatureAndHashAlgorithm) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		string contextString = context.IsServer ? "TLS 1.3, server CertificateVerify" : "TLS 1.3, client CertificateVerify";
		byte[] signature = Generate13CertificateVerify(context.Crypto, credentialedSigner, contextString, handshakeHash, signatureAndHashAlgorithm);
		return new DigitallySigned(signatureAndHashAlgorithm, signature);
	}

	private static byte[] Generate13CertificateVerify(TlsCrypto crypto, TlsCredentialedSigner credentialedSigner, string contextString, TlsHandshakeHash handshakeHash, SignatureAndHashAlgorithm signatureAndHashAlgorithm) {
		TlsStreamSigner streamSigner = credentialedSigner.GetStreamSigner();
		byte[] header = GetCertificateVerifyHeader(contextString);
		byte[] prfHash = GetCurrentPRFHash(handshakeHash);
		if (null != streamSigner) {
			OutputStream output = streamSigner.GetOutputStream();
			output.Write(header, 0, header.Length);
			output.Write(prfHash, 0, prfHash.Length);
			return streamSigner.GetSignature();
		}
		TlsHash tlsHash = CreateHash(crypto, signatureAndHashAlgorithm);
		tlsHash.Update(header, 0, header.Length);
		tlsHash.Update(prfHash, 0, prfHash.Length);
		byte[] hash = tlsHash.CalculateHash();
		return credentialedSigner.GenerateRawSignature(hash);
	}

	internal static void VerifyCertificateVerifyClient(TlsServerContext serverContext, CertificateRequest certificateRequest, DigitallySigned certificateVerify, TlsHandshakeHash handshakeHash) {
		SecurityParameters securityParameters = serverContext.GetSecurityParametersHandshake();
		Certificate clientCertificate = securityParameters.PeerCertificate;
		TlsCertificate verifyingCert = clientCertificate.GetCertificateAt(0);
		SignatureAndHashAlgorithm sigAndHashAlg = certificateVerify.Algorithm;
		short signatureAlgorithm;
		if (null == sigAndHashAlg) {
			signatureAlgorithm = verifyingCert.GetLegacySignatureAlgorithm();
			CheckClientCertificateType(certificateRequest, GetLegacyClientCertType(signatureAlgorithm), AlertDescription.unsupported_certificate);
		}
		else {
			Verify12SignatureAlgorithm(sigAndHashAlg, AlertDescription.illegal_parameter);
			VerifySupportedSignatureAlgorithm(Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ServerSigAlgs, (Vector<object>)null), sigAndHashAlg, AlertDescription.illegal_parameter);
			signatureAlgorithm = sigAndHashAlg.Signature;
			CheckClientCertificateType(certificateRequest, SignatureAlgorithm.GetClientCertificateType(signatureAlgorithm), AlertDescription.illegal_parameter);
		}
		// Verify the CertificateVerify message contains a correct signature.
		bool verified;
		try {
			TlsVerifier verifier = verifyingCert.CreateVerifier(signatureAlgorithm);
			TlsStreamVerifier streamVerifier = verifier.GetStreamVerifier(certificateVerify);
			if (streamVerifier != null) {
				handshakeHash.CopyBufferTo(streamVerifier.GetOutputStream());
				verified = streamVerifier.IsVerified();
			}
			else {
				byte[] hash;
				if (IsTlsV12(serverContext)) {
					hash = handshakeHash.GetFinalHash(SignatureScheme.GetCryptoHashAlgorithm(sigAndHashAlg));
				}
				else {
					hash = securityParameters.SessionHash;
				}
				verified = verifier.VerifyRawSignature(certificateVerify, hash);
			}
		}
		catch (TlsFatalAlert e) {
			throw e;
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new TlsFatalAlert(AlertDescription.decrypt_error, e);
		}
		if (!verified) {
			throw new TlsFatalAlert(AlertDescription.decrypt_error);
		}
	}

	internal static void Verify13CertificateVerifyClient(TlsServerContext serverContext, TlsHandshakeHash handshakeHash, CertificateVerify certificateVerify) {
		SecurityParameters securityParameters = serverContext.GetSecurityParametersHandshake();
		Vector<object> supportedAlgorithms = Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ServerSigAlgs, (Vector<object>)null);
		TlsCertificate certificate = securityParameters.PeerCertificate.GetCertificateAt(0);
		Verify13CertificateVerify(supportedAlgorithms, "TLS 1.3, client CertificateVerify", handshakeHash, certificate, certificateVerify);
	}

	internal static void Verify13CertificateVerifyServer(TlsClientContext clientContext, TlsHandshakeHash handshakeHash, CertificateVerify certificateVerify) {
		SecurityParameters securityParameters = clientContext.GetSecurityParametersHandshake();
		Vector<object> supportedAlgorithms = Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ClientSigAlgs, (Vector<object>)null);
		TlsCertificate certificate = securityParameters.PeerCertificate.GetCertificateAt(0);
		Verify13CertificateVerify(supportedAlgorithms, "TLS 1.3, server CertificateVerify", handshakeHash, certificate, certificateVerify);
	}

	private static void Verify13CertificateVerify(Vector<object> supportedAlgorithms, string contextString, TlsHandshakeHash handshakeHash, TlsCertificate certificate, CertificateVerify certificateVerify) {
		// Verify the CertificateVerify message contains a correct signature.
		bool verified;
		try {
			int signatureScheme = certificateVerify.Algorithm;
			SignatureAndHashAlgorithm algorithm = SignatureScheme.GetSignatureAndHashAlgorithm(signatureScheme);
			VerifySupportedSignatureAlgorithm(supportedAlgorithms, algorithm, AlertDescription.illegal_parameter);
			Tls13Verifier verifier = certificate.CreateVerifier(signatureScheme);
			byte[] header = GetCertificateVerifyHeader(contextString);
			byte[] prfHash = GetCurrentPRFHash(handshakeHash);
			OutputStream output = verifier.GetOutputStream();
			output.Write(header, 0, header.Length);
			output.Write(prfHash, 0, prfHash.Length);
			verified = verifier.VerifySignature(certificateVerify.Signature);
		}
		catch (TlsFatalAlert e) {
			throw e;
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new TlsFatalAlert(AlertDescription.decrypt_error, e);
		}
		if (!verified) {
			throw new TlsFatalAlert(AlertDescription.decrypt_error);
		}
	}

	private static byte[] GetCertificateVerifyHeader(string contextString) {
		int count = contextString.Length;
		byte[] header = new byte[64 + count + 1];
		for (int i = 0; i < 64; ++i) {
			header[i] = 0x20;
		}
		for (int i = 0; i < count; ++i) {
			char c = contextString[i];
			header[64 + i] = (byte)c;
		}
		header[64 + count] = 0x00;
		return header;
	}

	internal static void GenerateServerKeyExchangeSignature(TlsContext context, TlsCredentialedSigner credentials, DigestInputBuffer digestBuffer) {
		/*
		 * RFC 5246 4.7. digitally-signed element needs SignatureAndHashAlgorithm from TLS 1.2
		 */
		SignatureAndHashAlgorithm algorithm = GetSignatureAndHashAlgorithm(context.ServerVersion, credentials);
		TlsStreamSigner streamSigner = credentials.GetStreamSigner();
		byte[] signature;
		if (streamSigner != null) {
			SendSignatureInput(context, digestBuffer, streamSigner.GetOutputStream());
			signature = streamSigner.GetSignature();
		}
		else {
			byte[] hash = CalculateSignatureHash(context, algorithm, digestBuffer);
			signature = credentials.GenerateRawSignature(hash);
		}
		DigitallySigned digitallySigned = new DigitallySigned(algorithm, signature);
		digitallySigned.Encode(digestBuffer);
	}

	internal static void VerifyServerKeyExchangeSignature(TlsContext context, InputStream signatureInput, TlsCertificate serverCertificate, DigestInputBuffer digestBuffer) {
		DigitallySigned digitallySigned = DigitallySigned.Parse(context, signatureInput);
		SecurityParameters securityParameters = context.GetSecurityParametersHandshake();
		int keyExchangeAlgorithm = securityParameters.KeyExchangeAlgorithm;
		SignatureAndHashAlgorithm sigAndHashAlg = digitallySigned.Algorithm;
		short signatureAlgorithm;
		if (sigAndHashAlg == null) {
			signatureAlgorithm = GetLegacySignatureAlgorithmServer(keyExchangeAlgorithm);
		}
		else {
			signatureAlgorithm = sigAndHashAlg.Signature;
			if (!IsValidSignatureAlgorithmForServerKeyExchange(signatureAlgorithm, keyExchangeAlgorithm)) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
			Verify12SignatureAlgorithm(sigAndHashAlg, AlertDescription.illegal_parameter);
			VerifySupportedSignatureAlgorithm(Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ClientSigAlgs, (Vector<object>)null), sigAndHashAlg, AlertDescription.illegal_parameter);
		}
		TlsVerifier verifier = serverCertificate.CreateVerifier(signatureAlgorithm);
		TlsStreamVerifier streamVerifier = verifier.GetStreamVerifier(digitallySigned);
		bool verified;
		if (streamVerifier != null) {
			SendSignatureInput(context, digestBuffer, streamVerifier.GetOutputStream());
			verified = streamVerifier.IsVerified();
		}
		else {
			byte[] hash = CalculateSignatureHash(context, sigAndHashAlg, digestBuffer);
			verified = verifier.VerifyRawSignature(digitallySigned, hash);
		}
		if (!verified) {
			throw new TlsFatalAlert(AlertDescription.decrypt_error);
		}
	}

	internal static void TrackHashAlgorithmClient(TlsHandshakeHash handshakeHash, SignatureAndHashAlgorithm signatureAndHashAlgorithm) {
		int cryptoHashAlgorithm = SignatureScheme.GetCryptoHashAlgorithm(signatureAndHashAlgorithm);
		if (cryptoHashAlgorithm >= 0) {
			handshakeHash.TrackHashAlgorithm(cryptoHashAlgorithm);
		}
	}

	internal static void TrackHashAlgorithms(TlsHandshakeHash handshakeHash, Vector<object> supportedSignatureAlgorithms) {
		for (int i = 0; i < supportedSignatureAlgorithms.Size(); ++i) {
			SignatureAndHashAlgorithm signatureAndHashAlgorithm = (SignatureAndHashAlgorithm)supportedSignatureAlgorithms.ElementAt(i);
			int cryptoHashAlgorithm = SignatureScheme.GetCryptoHashAlgorithm(signatureAndHashAlgorithm);
			if (cryptoHashAlgorithm >= 0) {
				handshakeHash.TrackHashAlgorithm(cryptoHashAlgorithm);
			}
			else if (HashAlgorithm.Intrinsic == signatureAndHashAlgorithm.Hash) {
				handshakeHash.ForceBuffering();
			}
		}
	}

	public static bool HasSigningCapability(short clientCertificateType) {
		switch (clientCertificateType) {
		case ClientCertificateType.dss_sign:
		case ClientCertificateType.ecdsa_sign:
		case ClientCertificateType.rsa_sign:
			return true;
		default:
			return false;
		}
	}

	public static Vector<object> VectorOfSingle(object obj) {
		Vector<object> v = new Vector<object>(1);
		v.AddElement(obj);
		return v;
	}

	public static int GetCipherType(int cipherSuite) {
		int encryptionAlgorithm = GetEncryptionAlgorithm(cipherSuite);
		return GetEncryptionAlgorithmType(encryptionAlgorithm);
	}

	public static int GetEncryptionAlgorithm(int cipherSuite) {
		switch (cipherSuite) {
		case CipherSuite.TLS_GOSTR341112_256_WITH_28147_CNT_IMIT:
			return EncryptionAlgorithm._28147_CNT_IMIT;
		case CipherSuite.TLS_DH_anon_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_PSK_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA:
			return EncryptionAlgorithm._3DES_EDE_CBC;
		case CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DH_DSS_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DH_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_anon_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_PSK_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_PSK_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_WITH_AES_128_CBC_SHA:
			return EncryptionAlgorithm.AES_128_CBC;
		case CipherSuite.TLS_AES_128_CCM_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CCM:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256:
		case CipherSuite.TLS_PSK_WITH_AES_128_CCM:
		case CipherSuite.TLS_RSA_WITH_AES_128_CCM:
			return EncryptionAlgorithm.AES_128_CCM;
		case CipherSuite.TLS_AES_128_CCM_8_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256:
		case CipherSuite.TLS_PSK_DHE_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_PSK_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_RSA_WITH_AES_128_CCM_8:
			return EncryptionAlgorithm.AES_128_CCM_8;
		case CipherSuite.TLS_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256:
			return EncryptionAlgorithm.AES_128_GCM;
		case CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DH_DSS_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DH_RSA_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_ECDH_anon_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_PSK_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_PSK_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_WITH_AES_256_CBC_SHA:
			return EncryptionAlgorithm.AES_256_CBC;
		case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CCM:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM:
		case CipherSuite.TLS_PSK_WITH_AES_256_CCM:
		case CipherSuite.TLS_RSA_WITH_AES_256_CCM:
			return EncryptionAlgorithm.AES_256_CCM;
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_PSK_DHE_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_PSK_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_RSA_WITH_AES_256_CCM_8:
			return EncryptionAlgorithm.AES_256_CCM_8;
		case CipherSuite.TLS_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DH_anon_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384:
			return EncryptionAlgorithm.AES_256_GCM;
		case CipherSuite.TLS_DH_anon_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256:
			return EncryptionAlgorithm.ARIA_128_CBC;
		case CipherSuite.TLS_DH_anon_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_PSK_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256:
			return EncryptionAlgorithm.ARIA_128_GCM;
		case CipherSuite.TLS_DH_anon_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384:
			return EncryptionAlgorithm.ARIA_256_CBC;
		case CipherSuite.TLS_DH_anon_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_PSK_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384:
			return EncryptionAlgorithm.ARIA_256_GCM;
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256:
			return EncryptionAlgorithm.CAMELLIA_128_CBC;
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256:
			return EncryptionAlgorithm.CAMELLIA_128_GCM;
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384:
			return EncryptionAlgorithm.CAMELLIA_256_CBC;
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384:
			return EncryptionAlgorithm.CAMELLIA_256_GCM;
		case CipherSuite.TLS_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256:
			return EncryptionAlgorithm.CHACHA20_POLY1305;
		case CipherSuite.TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC:
			return EncryptionAlgorithm.KUZNYECHIK_CTR_OMAC;
		case CipherSuite.TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC:
			return EncryptionAlgorithm.MAGMA_CTR_OMAC;
		case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA:
		case CipherSuite.TLS_ECDH_anon_WITH_NULL_SHA:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_NULL_SHA:
		case CipherSuite.TLS_ECDH_RSA_WITH_NULL_SHA:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_NULL_SHA:
		case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA:
		case CipherSuite.TLS_ECDHE_RSA_WITH_NULL_SHA:
		case CipherSuite.TLS_PSK_WITH_NULL_SHA:
		case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA:
		case CipherSuite.TLS_RSA_WITH_NULL_SHA:
			return EncryptionAlgorithm.NULL;
		case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA256:
		case CipherSuite.TLS_PSK_WITH_NULL_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA256:
		case CipherSuite.TLS_RSA_WITH_NULL_SHA256:
			return EncryptionAlgorithm.NULL;
		case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA384:
		case CipherSuite.TLS_PSK_WITH_NULL_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA384:
			return EncryptionAlgorithm.NULL;
		case CipherSuite.TLS_SHA256_SHA256:
			return EncryptionAlgorithm.NULL_HMAC_SHA256;
		case CipherSuite.TLS_SHA384_SHA384:
			return EncryptionAlgorithm.NULL_HMAC_SHA384;
		case CipherSuite.TLS_DH_anon_WITH_SEED_CBC_SHA:
		case CipherSuite.TLS_DH_DSS_WITH_SEED_CBC_SHA:
		case CipherSuite.TLS_DH_RSA_WITH_SEED_CBC_SHA:
		case CipherSuite.TLS_DHE_DSS_WITH_SEED_CBC_SHA:
		case CipherSuite.TLS_DHE_RSA_WITH_SEED_CBC_SHA:
		case CipherSuite.TLS_RSA_WITH_SEED_CBC_SHA:
			return EncryptionAlgorithm.SEED_CBC;
		case CipherSuite.TLS_SM4_CCM_SM3:
			return EncryptionAlgorithm.SM4_CCM;
		case CipherSuite.TLS_SM4_GCM_SM3:
			return EncryptionAlgorithm.SM4_GCM;
		default:
			return -1;
		}
	}

	public static int GetEncryptionAlgorithmType(int encryptionAlgorithm) {
		switch (encryptionAlgorithm) {
		case EncryptionAlgorithm.AES_128_CCM:
		case EncryptionAlgorithm.AES_128_CCM_8:
		case EncryptionAlgorithm.AES_128_GCM:
		case EncryptionAlgorithm.AES_256_CCM:
		case EncryptionAlgorithm.AES_256_CCM_8:
		case EncryptionAlgorithm.AES_256_GCM:
		case EncryptionAlgorithm.ARIA_128_GCM:
		case EncryptionAlgorithm.ARIA_256_GCM:
		case EncryptionAlgorithm.CAMELLIA_128_GCM:
		case EncryptionAlgorithm.CAMELLIA_256_GCM:
		case EncryptionAlgorithm.CHACHA20_POLY1305:
		case EncryptionAlgorithm.NULL_HMAC_SHA256:
		case EncryptionAlgorithm.NULL_HMAC_SHA384:
		case EncryptionAlgorithm.SM4_CCM:
		case EncryptionAlgorithm.SM4_GCM:
			return CipherType.aead;
		case EncryptionAlgorithm.RC2_CBC_40:
		case EncryptionAlgorithm.IDEA_CBC:
		case EncryptionAlgorithm.DES40_CBC:
		case EncryptionAlgorithm.DES_CBC:
		case EncryptionAlgorithm._3DES_EDE_CBC:
		case EncryptionAlgorithm.AES_128_CBC:
		case EncryptionAlgorithm.AES_256_CBC:
		case EncryptionAlgorithm.ARIA_128_CBC:
		case EncryptionAlgorithm.ARIA_256_CBC:
		case EncryptionAlgorithm.CAMELLIA_128_CBC:
		case EncryptionAlgorithm.CAMELLIA_256_CBC:
		case EncryptionAlgorithm.SEED_CBC:
		case EncryptionAlgorithm.SM4_CBC:
			return CipherType.block;
		case EncryptionAlgorithm._28147_CNT_IMIT:
		case EncryptionAlgorithm.KUZNYECHIK_CTR_OMAC:
		case EncryptionAlgorithm.MAGMA_CTR_OMAC:
		case EncryptionAlgorithm.NULL:
		case EncryptionAlgorithm.RC4_40:
		case EncryptionAlgorithm.RC4_128:
			return CipherType.stream;
		default:
			return -1;
		}
	}

	public static int GetKeyExchangeAlgorithm(int cipherSuite) {
		switch (cipherSuite) {
		case CipherSuite.TLS_DH_anon_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DH_anon_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DH_anon_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_anon_WITH_SEED_CBC_SHA:
			return KeyExchangeAlgorithm.DH_anon;
		case CipherSuite.TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_DH_DSS_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DH_DSS_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DH_DSS_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_SEED_CBC_SHA:
			return KeyExchangeAlgorithm.DH_DSS;
		case CipherSuite.TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_DH_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DH_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DH_RSA_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_SEED_CBC_SHA:
			return KeyExchangeAlgorithm.DH_RSA;
		case CipherSuite.TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_SEED_CBC_SHA:
			return KeyExchangeAlgorithm.DHE_DSS;
		case CipherSuite.TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CCM:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CCM:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA:
		case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA384:
		case CipherSuite.TLS_PSK_DHE_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_PSK_DHE_WITH_AES_256_CCM_8:
			return KeyExchangeAlgorithm.DHE_PSK;
		case CipherSuite.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_SEED_CBC_SHA:
			return KeyExchangeAlgorithm.DHE_RSA;
		case CipherSuite.TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDH_anon_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDH_anon_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDH_anon_WITH_NULL_SHA:
			return KeyExchangeAlgorithm.ECDH_anon;
		case CipherSuite.TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_NULL_SHA:
			return KeyExchangeAlgorithm.ECDH_ECDSA;
		case CipherSuite.TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_NULL_SHA:
			return KeyExchangeAlgorithm.ECDH_RSA;
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_NULL_SHA:
			return KeyExchangeAlgorithm.ECDHE_ECDSA;
		case CipherSuite.TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA:
		case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA384:
			return KeyExchangeAlgorithm.ECDHE_PSK;
		case CipherSuite.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_NULL_SHA:
			return KeyExchangeAlgorithm.ECDHE_RSA;
		case CipherSuite.TLS_GOSTR341112_256_WITH_28147_CNT_IMIT:
		case CipherSuite.TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC:
		case CipherSuite.TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC:
			return KeyExchangeAlgorithm.GOSTR341112_256;
		case CipherSuite.TLS_AES_128_CCM_8_SHA256:
		case CipherSuite.TLS_AES_128_CCM_SHA256:
		case CipherSuite.TLS_AES_128_GCM_SHA256:
		case CipherSuite.TLS_AES_256_GCM_SHA384:
		case CipherSuite.TLS_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_SHA256_SHA256:
		case CipherSuite.TLS_SHA384_SHA384:
		case CipherSuite.TLS_SM4_CCM_SM3:
		case CipherSuite.TLS_SM4_GCM_SM3:
			return KeyExchangeAlgorithm.NULL;
		case CipherSuite.TLS_PSK_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_PSK_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_PSK_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_PSK_WITH_AES_128_CCM:
		case CipherSuite.TLS_PSK_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_PSK_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_PSK_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_PSK_WITH_AES_256_CCM:
		case CipherSuite.TLS_PSK_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_PSK_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_PSK_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_PSK_WITH_NULL_SHA:
		case CipherSuite.TLS_PSK_WITH_NULL_SHA256:
		case CipherSuite.TLS_PSK_WITH_NULL_SHA384:
			return KeyExchangeAlgorithm.PSK;
		case CipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_AES_128_CCM:
		case CipherSuite.TLS_RSA_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_AES_256_CCM:
		case CipherSuite.TLS_RSA_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_WITH_NULL_SHA:
		case CipherSuite.TLS_RSA_WITH_NULL_SHA256:
		case CipherSuite.TLS_RSA_WITH_SEED_CBC_SHA:
			return KeyExchangeAlgorithm.RSA;
		case CipherSuite.TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA:
		case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA384:
			return KeyExchangeAlgorithm.RSA_PSK;
		case CipherSuite.TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_WITH_AES_256_CBC_SHA:
			return KeyExchangeAlgorithm.SRP;
		case CipherSuite.TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA:
			return KeyExchangeAlgorithm.SRP_DSS;
		case CipherSuite.TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA:
			return KeyExchangeAlgorithm.SRP_RSA;
		default:
			return -1;
		}
	}

	public static System.Collections.Generic.IList<System.Int32> GetKeyExchangeAlgorithms(int[] cipherSuites) {
		Vector<object> result = new Vector<object>();
		if (null != cipherSuites) {
			for (int i = 0; i < cipherSuites.Length; ++i) {
				AddToSet(result, GetKeyExchangeAlgorithm(cipherSuites[i]));
			}
			result.RemoveElement(Integers.ValueOf(-1));
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int32>(result);
	}

	public static int GetMacAlgorithm(int cipherSuite) {
		switch (cipherSuite) {
		case CipherSuite.TLS_AES_128_CCM_SHA256:
		case CipherSuite.TLS_AES_128_CCM_8_SHA256:
		case CipherSuite.TLS_AES_128_GCM_SHA256:
		case CipherSuite.TLS_AES_256_GCM_SHA384:
		case CipherSuite.TLS_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DH_anon_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CCM:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CCM:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_PSK_DHE_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_PSK_DHE_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_PSK_WITH_AES_128_CCM:
		case CipherSuite.TLS_PSK_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_PSK_WITH_AES_256_CCM:
		case CipherSuite.TLS_PSK_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_PSK_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_PSK_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_RSA_WITH_AES_128_CCM:
		case CipherSuite.TLS_RSA_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_WITH_AES_256_CCM:
		case CipherSuite.TLS_RSA_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_SHA256_SHA256:
		case CipherSuite.TLS_SHA384_SHA384:
		case CipherSuite.TLS_SM4_CCM_SM3:
		case CipherSuite.TLS_SM4_GCM_SM3:
			return MacAlgorithm._null;
		case CipherSuite.TLS_DH_anon_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_DH_anon_WITH_SEED_CBC_SHA:
		case CipherSuite.TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_DH_DSS_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DH_DSS_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_DH_DSS_WITH_SEED_CBC_SHA:
		case CipherSuite.TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_DH_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DH_RSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_DH_RSA_WITH_SEED_CBC_SHA:
		case CipherSuite.TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_DHE_DSS_WITH_SEED_CBC_SHA:
		case CipherSuite.TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA:
		case CipherSuite.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_DHE_RSA_WITH_SEED_CBC_SHA:
		case CipherSuite.TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDH_anon_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDH_anon_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDH_anon_WITH_NULL_SHA:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_NULL_SHA:
		case CipherSuite.TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDH_RSA_WITH_NULL_SHA:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_NULL_SHA:
		case CipherSuite.TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA:
		case CipherSuite.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_ECDHE_RSA_WITH_NULL_SHA:
		case CipherSuite.TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_PSK_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_PSK_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_PSK_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_PSK_WITH_NULL_SHA:
		case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA:
		case CipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA:
		case CipherSuite.TLS_RSA_WITH_NULL_SHA:
		case CipherSuite.TLS_RSA_WITH_SEED_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_WITH_AES_128_CBC_SHA:
		case CipherSuite.TLS_SRP_SHA_WITH_AES_256_CBC_SHA:
			return MacAlgorithm.hmac_sha1;
		case CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_PSK_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_PSK_WITH_NULL_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA256:
		case CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_NULL_SHA256:
			return MacAlgorithm.hmac_sha256;
		case CipherSuite.TLS_DH_anon_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_PSK_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_PSK_WITH_NULL_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA384:
		case CipherSuite.TLS_RSA_WITH_ARIA_256_CBC_SHA384:
			return MacAlgorithm.hmac_sha384;
		default:
			return -1;
		}
	}

	public static ProtocolVersion GetMinimumVersion(int cipherSuite) {
		switch (cipherSuite) {
		case CipherSuite.TLS_AES_128_CCM_SHA256:
		case CipherSuite.TLS_AES_128_CCM_8_SHA256:
		case CipherSuite.TLS_AES_128_GCM_SHA256:
		case CipherSuite.TLS_AES_256_GCM_SHA384:
		case CipherSuite.TLS_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_SHA256_SHA256:
		case CipherSuite.TLS_SHA384_SHA384:
		case CipherSuite.TLS_SM4_CCM_SM3:
		case CipherSuite.TLS_SM4_GCM_SM3:
			return ProtocolVersion.TLSv13;
		case CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DH_anon_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DH_anon_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CCM:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CCM:
		case CipherSuite.TLS_DHE_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_GOSTR341112_256_WITH_28147_CNT_IMIT:
		case CipherSuite.TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC:
		case CipherSuite.TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC:
		case CipherSuite.TLS_PSK_DHE_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_PSK_DHE_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_PSK_WITH_AES_128_CCM:
		case CipherSuite.TLS_PSK_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_PSK_WITH_AES_256_CCM:
		case CipherSuite.TLS_PSK_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_PSK_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_PSK_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256:
		case CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_AES_128_CCM:
		case CipherSuite.TLS_RSA_WITH_AES_128_CCM_8:
		case CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_AES_256_CCM:
		case CipherSuite.TLS_RSA_WITH_AES_256_CCM_8:
		case CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_WITH_ARIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_ARIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_WITH_ARIA_256_CBC_SHA384:
		case CipherSuite.TLS_RSA_WITH_ARIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256:
		case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384:
		case CipherSuite.TLS_RSA_WITH_NULL_SHA256:
			return ProtocolVersion.TLSv12;
		default:
			return ProtocolVersion.SSLv3;
		}
	}

	public static System.Collections.Generic.IList<System.Int32> GetNamedGroupRoles(int[] cipherSuites) {
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int32>(Org.BouncyCastle.Sharpen.NetCollections.From(GetNamedGroupRoles(Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int32>(Org.BouncyCastle.Sharpen.NetCollections.From(GetKeyExchangeAlgorithms(cipherSuites), (Vector<object>)null))), (Vector<object>)null));
	}

	public static System.Collections.Generic.IList<System.Int32> GetNamedGroupRoles(System.Collections.Generic.IList<System.Int32> keyExchangeAlgorithms) {
		Vector<object> keyExchangeAlgorithms_ = Org.BouncyCastle.Sharpen.NetCollections.From(keyExchangeAlgorithms, (Vector<object>)null);
		Vector<object> result = new Vector<object>();
		for (int i = 0; i < keyExchangeAlgorithms_.Size(); ++i) {
			int keyExchangeAlgorithm = ((int?)keyExchangeAlgorithms_.ElementAt(i)).IntValue();
			switch (keyExchangeAlgorithm) {
			case KeyExchangeAlgorithm.DH_anon:
			case KeyExchangeAlgorithm.DH_DSS:
			case KeyExchangeAlgorithm.DH_RSA:
			case KeyExchangeAlgorithm.DHE_DSS:
			case KeyExchangeAlgorithm.DHE_PSK:
			case KeyExchangeAlgorithm.DHE_RSA:
				{
					AddToSet(result, NamedGroupRole.dh);
					break;
				}
			case KeyExchangeAlgorithm.ECDH_anon:
			case KeyExchangeAlgorithm.ECDH_RSA:
			case KeyExchangeAlgorithm.ECDHE_PSK:
			case KeyExchangeAlgorithm.ECDHE_RSA:
				{
					AddToSet(result, NamedGroupRole.ecdh);
					break;
				}
			case KeyExchangeAlgorithm.ECDH_ECDSA:
			case KeyExchangeAlgorithm.ECDHE_ECDSA:
				{
					AddToSet(result, NamedGroupRole.ecdh);
					AddToSet(result, NamedGroupRole.ecdsa);
					break;
				}
			case KeyExchangeAlgorithm.NULL:
				{
					// TODO[tls13] We're conservatively adding both here, though maybe only one is needed
					AddToSet(result, NamedGroupRole.dh);
					AddToSet(result, NamedGroupRole.ecdh);
					AddToSet(result, NamedGroupRole.kem);
					break;
				}
			}
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int32>(result);
	}

	public static bool IsAeadCipherSuite(int cipherSuite) {
		return CipherType.aead == GetCipherType(cipherSuite);
	}

	public static bool IsBlockCipherSuite(int cipherSuite) {
		return CipherType.block == GetCipherType(cipherSuite);
	}

	public static bool IsStreamCipherSuite(int cipherSuite) {
		return CipherType.stream == GetCipherType(cipherSuite);
	}

	/*
	 * @return Whether a server can select the specified cipher suite given the available signature
	 *         algorithms for ServerKeyExchange.
	 */
	public static bool IsValidCipherSuiteForSignatureAlgorithms(int cipherSuite, System.Collections.Generic.IList<System.Int16> sigAlgs) {
		Vector<object> sigAlgs_ = Org.BouncyCastle.Sharpen.NetCollections.From(sigAlgs, (Vector<object>)null);
		int keyExchangeAlgorithm = GetKeyExchangeAlgorithm(cipherSuite);
		switch (keyExchangeAlgorithm) {
		case KeyExchangeAlgorithm.DHE_DSS:
		case KeyExchangeAlgorithm.DHE_RSA:
		case KeyExchangeAlgorithm.ECDHE_ECDSA:
		case KeyExchangeAlgorithm.ECDHE_RSA:
		case KeyExchangeAlgorithm.NULL:
		case KeyExchangeAlgorithm.SRP_RSA:
		case KeyExchangeAlgorithm.SRP_DSS:
			break;
		default:
			return true;
		}
		int count = sigAlgs_.Size();
		for (int i = 0; i < count; ++i) {
			short? sigAlg = (short?)sigAlgs_.ElementAt(i);
			if (null != sigAlg) {
				short signatureAlgorithm = sigAlg.ShortValue();
				if (IsValidSignatureAlgorithmForServerKeyExchange(signatureAlgorithm, keyExchangeAlgorithm)) {
					return true;
				}
			}
		}
		return false;
	}

	/*
	 * @deprecated Use {@link #isValidVersionForCipherSuite(int, ProtocolVersion)} instead.
	 */
	public static bool IsValidCipherSuiteForVersion(int cipherSuite, ProtocolVersion version) {
		return IsValidVersionForCipherSuite(cipherSuite, version);
	}

	internal static bool IsValidCipherSuiteSelection(int[] offeredCipherSuites, int cipherSuite) {
		return null != offeredCipherSuites && Arrays.Contains(offeredCipherSuites, cipherSuite) && CipherSuite.TLS_NULL_WITH_NULL_NULL != cipherSuite && !CipherSuite.IsScsv(cipherSuite);
	}

	internal static bool IsValidKeyShareSelection(ProtocolVersion negotiatedVersion, int[] clientSupportedGroups, Hashtable<object, object> clientAgreements, int keyShareGroup) {
		return null != clientSupportedGroups && Arrays.Contains(clientSupportedGroups, keyShareGroup) && !clientAgreements.ContainsKey(Integers.ValueOf(keyShareGroup)) && NamedGroup.CanBeNegotiated(keyShareGroup, negotiatedVersion);
	}

	internal static bool IsValidSignatureAlgorithmForServerKeyExchange(short signatureAlgorithm, int keyExchangeAlgorithm) {
		switch (keyExchangeAlgorithm) {
		case KeyExchangeAlgorithm.DHE_RSA:
		case KeyExchangeAlgorithm.ECDHE_RSA:
		case KeyExchangeAlgorithm.SRP_RSA:
			switch (signatureAlgorithm) {
			case SignatureAlgorithm.rsa:
			case SignatureAlgorithm.rsa_pss_rsae_sha256:
			case SignatureAlgorithm.rsa_pss_rsae_sha384:
			case SignatureAlgorithm.rsa_pss_rsae_sha512:
			case SignatureAlgorithm.rsa_pss_pss_sha256:
			case SignatureAlgorithm.rsa_pss_pss_sha384:
			case SignatureAlgorithm.rsa_pss_pss_sha512:
				return true;
			default:
				return false;
			}
			goto case KeyExchangeAlgorithm.DHE_DSS;
		case KeyExchangeAlgorithm.DHE_DSS:
		case KeyExchangeAlgorithm.SRP_DSS:
			return SignatureAlgorithm.dsa == signatureAlgorithm;
		case KeyExchangeAlgorithm.ECDHE_ECDSA:
			switch (signatureAlgorithm) {
			case SignatureAlgorithm.ecdsa:
			case SignatureAlgorithm.ed25519:
			case SignatureAlgorithm.ed448:
				return true;
			default:
				return false;
			}
			goto case KeyExchangeAlgorithm.NULL;
		case KeyExchangeAlgorithm.NULL:
			return SignatureAlgorithm.anonymous != signatureAlgorithm;
		case KeyExchangeAlgorithm.GOSTR341112_256:
		default:
			return false;
		}
	}

	public static bool IsValidSignatureSchemeForServerKeyExchange(int signatureScheme, int keyExchangeAlgorithm) {
		short signatureAlgorithm = SignatureScheme.GetSignatureAlgorithm(signatureScheme);
		return IsValidSignatureAlgorithmForServerKeyExchange(signatureAlgorithm, keyExchangeAlgorithm);
	}

	/*
	 * RFC 9147 5.3: "only suites with DTLS-OK=Y may be used". The TLS 1.3 suites divide on whether their
	 * cipher has a record number encryption defined: RFC 9147 4.2.3 gives the mask for AES (AES-ECB) and for
	 * ChaCha20, and "Future cipher suites, which are not based on AES or ChaCha20, MUST define their own
	 * record sequence number encryption in order to be used with DTLS". The SM4 suites of RFC 8998 define
	 * none and are registered DTLS-OK=N, so they cannot be used in DTLS 1.3 at all, whatever a cipher
	 * implementation might improvise. Eligibility is decided here, in suite selection, rather than left to
	 * fail once the keys exist.
	 *
	 * TODO[dtls13] The RFC 9150 integrity-only suites (NULL_HMAC_SHA256/SHA384) are DTLS-OK=Y - RFC 9150 9
	 * specifies "no protection" for the record number - but Tls13NullCipher does not yet implement
	 * TlsDTLS13Cipher, so they are excluded until it does.
	 */
	internal static bool IsValidCipherSuiteForDTLSv13(int cipherSuite) {
		switch (cipherSuite) {
		case CipherSuite.TLS_AES_128_CCM_SHA256:
		case CipherSuite.TLS_AES_128_CCM_8_SHA256:
		case CipherSuite.TLS_AES_128_GCM_SHA256:
		case CipherSuite.TLS_AES_256_GCM_SHA384:
		case CipherSuite.TLS_CHACHA20_POLY1305_SHA256:
			return true;
		default:
			return false;
		}
	}

	public static bool IsValidVersionForCipherSuite(int cipherSuite, ProtocolVersion version) {
		if (ProtocolVersion.DTLSv13.IsEqualOrEarlierVersionOf(version) && !IsValidCipherSuiteForDTLSv13(cipherSuite)) {
			return false;
		}
		version = version.GetEquivalentTlsVersion();
		ProtocolVersion minimumVersion = GetMinimumVersion(cipherSuite);
		if (minimumVersion == version) {
			return true;
		}
		if (!minimumVersion.IsEarlierVersionOf(version)) {
			return false;
		}
		return ProtocolVersion.TLSv13.IsEqualOrEarlierVersionOf(minimumVersion) || ProtocolVersion.TLSv13.IsLaterVersionOf(version);
	}

	public static SignatureAndHashAlgorithm ChooseSignatureAndHashAlgorithm(TlsContext context, System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> sigHashAlgs, short signatureAlgorithm) {
		Vector<object> sigHashAlgs_ = Org.BouncyCastle.Sharpen.NetCollections.From(sigHashAlgs, (Vector<object>)null);
		return ChooseSignatureAndHashAlgorithm(context.ServerVersion, Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(sigHashAlgs_), signatureAlgorithm);
	}

	public static SignatureAndHashAlgorithm ChooseSignatureAndHashAlgorithm(ProtocolVersion negotiatedVersion, System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> sigHashAlgs, short signatureAlgorithm) {
		Vector<object> sigHashAlgs_ = Org.BouncyCastle.Sharpen.NetCollections.From(sigHashAlgs, (Vector<object>)null);
		if (!IsTlsV12(negotiatedVersion)) {
			return null;
		}
		if (sigHashAlgs_ == null) {
			/*
			 * TODO[tls13] RFC 8446 4.2.3 Clients which desire the server to authenticate itself via
			 * a certificate MUST send the "signature_algorithms" extension.
			 */
			sigHashAlgs_ = Org.BouncyCastle.Sharpen.NetCollections.From(GetDefaultSignatureAlgorithms(signatureAlgorithm), (Vector<object>)null);
		}
		SignatureAndHashAlgorithm result = null;
		for (int i = 0; i < sigHashAlgs_.Size(); ++i) {
			SignatureAndHashAlgorithm sigHashAlg = (SignatureAndHashAlgorithm)sigHashAlgs_.ElementAt(i);
			if (sigHashAlg.Signature == signatureAlgorithm) {
				short hash = sigHashAlg.Hash;
				if (hash < MINIMUM_HASH_STRICT) {
					continue;
				}
				if (result == null) {
					result = sigHashAlg;
					continue;
				}
				short current = result.Hash;
				if (current < MINIMUM_HASH_PREFERRED) {
					if (hash > current) {
						result = sigHashAlg;
					}
				}
				else if (hash >= MINIMUM_HASH_PREFERRED) {
					if (hash < current) {
						result = sigHashAlg;
					}
				}
			}
		}
		if (result == null) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return result;
	}

	public static System.Collections.Generic.IList<System.Int16> GetUsableSignatureAlgorithms(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> sigHashAlgs) {
		Vector<object> sigHashAlgs_ = Org.BouncyCastle.Sharpen.NetCollections.From(sigHashAlgs, (Vector<object>)null);
		if (sigHashAlgs_ == null) {
			Vector<object> v = new Vector<object>(3);
			v.AddElement(Shorts.ValueOf(SignatureAlgorithm.rsa));
			v.AddElement(Shorts.ValueOf(SignatureAlgorithm.dsa));
			v.AddElement(Shorts.ValueOf(SignatureAlgorithm.ecdsa));
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int16>(v);
		}
		Vector<object> v_1 = new Vector<object>();
		for (int i = 0; i < sigHashAlgs_.Size(); ++i) {
			SignatureAndHashAlgorithm sigHashAlg = (SignatureAndHashAlgorithm)sigHashAlgs_.ElementAt(i);
			if (sigHashAlg.Hash >= MINIMUM_HASH_STRICT) {
				short? sigAlg = Shorts.ValueOf(sigHashAlg.Signature);
				if (!v_1.Contains(sigAlg)) {
					// TODO Check for crypto support before choosing (or pass in cached list?)
					v_1.AddElement(sigAlg);
				}
			}
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Int16>(v_1);
	}

	public static int GetCommonCipherSuite13(ProtocolVersion negotiatedVersion, int[] peerCipherSuites, int[] localCipherSuites, bool useLocalOrder) {
		int[] ordered = peerCipherSuites;
		int[] unordered = localCipherSuites;
		if (useLocalOrder) {
			ordered = localCipherSuites;
			unordered = peerCipherSuites;
		}
		for (int i = 0; i < ordered.Length; ++i) {
			int candidate = ordered[i];
			if (Arrays.Contains(unordered, candidate) && IsValidVersionForCipherSuite(candidate, negotiatedVersion)) {
				return candidate;
			}
		}
		return -1;
	}

	public static int[] GetCommonCipherSuites(int[] peerCipherSuites, int[] localCipherSuites, bool useLocalOrder) {
		int[] ordered = peerCipherSuites;
		int[] unordered = localCipherSuites;
		if (useLocalOrder) {
			ordered = localCipherSuites;
			unordered = peerCipherSuites;
		}
		int count = 0;
		int limit = JavaMath.Min(ordered.Length, unordered.Length);
		int[] candidates = new int[limit];
		for (int i = 0; i < ordered.Length; ++i) {
			int candidate = ordered[i];
			if (!Contains(candidates, 0, count, candidate) && Arrays.Contains(unordered, candidate)) {
				candidates[count++] = candidate;
			}
		}
		if (count < limit) {
			candidates = Arrays.CopyOf(candidates, count);
		}
		return candidates;
	}

	public static int[] GetSupportedCipherSuites(TlsCrypto crypto, int[] suites) {
		return GetSupportedCipherSuites(crypto, suites, 0, suites.Length);
	}

	/*
	 * @deprecated Use {@link #getSupportedCipherSuites(TlsCrypto, int[], int, int)} instead.
	 */
	public static int[] GetSupportedCipherSuites(TlsCrypto crypto, int[] suites, int suitesCount) {
		return GetSupportedCipherSuites(crypto, suites, 0, suitesCount);
	}

	public static int[] GetSupportedCipherSuites(TlsCrypto crypto, int[] suites, int suitesOff, int suitesCount) {
		int[] supported = new int[suitesCount];
		int count = 0;
		for (int i = 0; i < suitesCount; ++i) {
			int suite = suites[suitesOff + i];
			if (IsSupportedCipherSuite(crypto, suite)) {
				supported[count++] = suite;
			}
		}
		if (count < suitesCount) {
			supported = Arrays.CopyOf(supported, count);
		}
		return supported;
	}

	public static bool IsSupportedCipherSuite(TlsCrypto crypto, int cipherSuite) {
		int keyExchangeAlgorithm = GetKeyExchangeAlgorithm(cipherSuite);
		if (!IsSupportedKeyExchange(crypto, keyExchangeAlgorithm)) {
			return false;
		}
		int encryptionAlgorithm = GetEncryptionAlgorithm(cipherSuite);
		if (encryptionAlgorithm < 0 || !crypto.HasEncryptionAlgorithm(encryptionAlgorithm)) {
			return false;
		}
		int macAlgorithm = GetMacAlgorithm(cipherSuite);
		if (macAlgorithm != MacAlgorithm._null) {
			if (macAlgorithm < 0 || !crypto.HasMacAlgorithm(macAlgorithm)) {
				return false;
			}
		}
		return true;
	}

	public static bool IsSupportedKeyExchange(TlsCrypto crypto, int keyExchangeAlgorithm) {
		switch (keyExchangeAlgorithm) {
		case KeyExchangeAlgorithm.DH_anon:
		case KeyExchangeAlgorithm.DH_DSS:
		case KeyExchangeAlgorithm.DH_RSA:
		case KeyExchangeAlgorithm.DHE_PSK:
			return crypto.HasDHAgreement();
		case KeyExchangeAlgorithm.DHE_DSS:
			return crypto.HasDHAgreement() && crypto.HasSignatureAlgorithm(SignatureAlgorithm.dsa);
		case KeyExchangeAlgorithm.DHE_RSA:
			return crypto.HasDHAgreement() && HasAnyRSASigAlgs(crypto);
		case KeyExchangeAlgorithm.ECDH_anon:
		case KeyExchangeAlgorithm.ECDH_ECDSA:
		case KeyExchangeAlgorithm.ECDH_RSA:
		case KeyExchangeAlgorithm.ECDHE_PSK:
			return crypto.HasECDHAgreement();
		case KeyExchangeAlgorithm.ECDHE_ECDSA:
			return crypto.HasECDHAgreement() && (crypto.HasSignatureAlgorithm(SignatureAlgorithm.ecdsa) || crypto.HasSignatureAlgorithm(SignatureAlgorithm.ed25519) || crypto.HasSignatureAlgorithm(SignatureAlgorithm.ed448));
		case KeyExchangeAlgorithm.ECDHE_RSA:
			return crypto.HasECDHAgreement() && HasAnyRSASigAlgs(crypto);
		case KeyExchangeAlgorithm.NULL:
		case KeyExchangeAlgorithm.PSK:
			return true;
		case KeyExchangeAlgorithm.RSA:
		case KeyExchangeAlgorithm.RSA_PSK:
			return crypto.HasRsaEncryption();
		case KeyExchangeAlgorithm.SRP:
			return crypto.HasSrpAuthentication();
		case KeyExchangeAlgorithm.SRP_DSS:
			return crypto.HasSrpAuthentication() && crypto.HasSignatureAlgorithm(SignatureAlgorithm.dsa);
		case KeyExchangeAlgorithm.SRP_RSA:
			return crypto.HasSrpAuthentication() && HasAnyRSASigAlgs(crypto);
		// TODO[RFC 9189]
		case KeyExchangeAlgorithm.GOSTR341112_256:
		default:
			return false;
		}
	}

	public static bool IsSupportedNamedGroup(TlsCrypto crypto, int namedGroup) {
		if (!NamedGroup.RefersToASpecificHybrid(namedGroup)) {
			return crypto.HasNamedGroup(namedGroup);
		}
		return crypto.HasNamedGroup(NamedGroup.GetHybridFirst(namedGroup)) && crypto.HasNamedGroup(NamedGroup.GetHybridSecond(namedGroup));
	}

	internal static bool HasAnyRSASigAlgs(TlsCrypto crypto) {
		return crypto.HasSignatureAlgorithm(SignatureAlgorithm.rsa) || crypto.HasSignatureAlgorithm(SignatureAlgorithm.rsa_pss_rsae_sha256) || crypto.HasSignatureAlgorithm(SignatureAlgorithm.rsa_pss_rsae_sha384) || crypto.HasSignatureAlgorithm(SignatureAlgorithm.rsa_pss_rsae_sha512) || crypto.HasSignatureAlgorithm(SignatureAlgorithm.rsa_pss_pss_sha256) || crypto.HasSignatureAlgorithm(SignatureAlgorithm.rsa_pss_pss_sha384) || crypto.HasSignatureAlgorithm(SignatureAlgorithm.rsa_pss_pss_sha512);
	}

	internal static byte[] GetCurrentPRFHash(TlsHandshakeHash handshakeHash) {
		return handshakeHash.ForkPrfHash().CalculateHash();
	}

	private static TlsHash CreateHash(TlsCrypto crypto, short hashAlgorithm) {
		return crypto.CreateHash(TlsCryptoUtilities.GetHash(hashAlgorithm));
	}

	private static TlsHash CreateHash(TlsCrypto crypto, SignatureAndHashAlgorithm signatureAndHashAlgorithm) {
		return crypto.CreateHash(SignatureScheme.GetCryptoHashAlgorithm(signatureAndHashAlgorithm));
	}

	private static TlsKeyExchange CreateKeyExchangeClient(TlsClient client, int keyExchange) {
		TlsKeyExchangeFactory factory = client.GetKeyExchangeFactory();
		switch (keyExchange) {
		case KeyExchangeAlgorithm.DH_anon:
			return factory.CreateDHanonKeyExchangeClient(keyExchange, client.GetDHGroupVerifier());
		case KeyExchangeAlgorithm.DH_DSS:
		case KeyExchangeAlgorithm.DH_RSA:
			return factory.CreateDHKeyExchange(keyExchange);
		case KeyExchangeAlgorithm.DHE_DSS:
		case KeyExchangeAlgorithm.DHE_RSA:
			return factory.CreateDheKeyExchangeClient(keyExchange, client.GetDHGroupVerifier());
		case KeyExchangeAlgorithm.ECDH_anon:
			return factory.CreateECDHanonKeyExchangeClient(keyExchange);
		case KeyExchangeAlgorithm.ECDH_ECDSA:
		case KeyExchangeAlgorithm.ECDH_RSA:
			return factory.CreateECDHKeyExchange(keyExchange);
		case KeyExchangeAlgorithm.ECDHE_ECDSA:
		case KeyExchangeAlgorithm.ECDHE_RSA:
			return factory.CreateECDheKeyExchangeClient(keyExchange);
		case KeyExchangeAlgorithm.RSA:
			return factory.CreateRsaKeyExchange(keyExchange);
		case KeyExchangeAlgorithm.DHE_PSK:
			return factory.CreatePskKeyExchangeClient(keyExchange, client.GetPskIdentity(), client.GetDHGroupVerifier());
		case KeyExchangeAlgorithm.ECDHE_PSK:
		case KeyExchangeAlgorithm.PSK:
		case KeyExchangeAlgorithm.RSA_PSK:
			return factory.CreatePskKeyExchangeClient(keyExchange, client.GetPskIdentity(), null);
		case KeyExchangeAlgorithm.SRP:
		case KeyExchangeAlgorithm.SRP_DSS:
		case KeyExchangeAlgorithm.SRP_RSA:
			return factory.CreateSrpKeyExchangeClient(keyExchange, client.GetSrpIdentity(), client.GetSrpConfigVerifier());
		default:
			/*
			 * Note: internal error here; the TlsProtocol implementation verifies that the
			 * server-selected cipher suite was in the list of client-offered cipher suites, so if
			 * we now can't produce an implementation, we shouldn't have offered it!
			 */
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	private static TlsKeyExchange CreateKeyExchangeServer(TlsServer server, int keyExchange) {
		TlsKeyExchangeFactory factory = server.GetKeyExchangeFactory();
		switch (keyExchange) {
		case KeyExchangeAlgorithm.DH_anon:
			return factory.CreateDHanonKeyExchangeServer(keyExchange, server.GetDHConfig());
		case KeyExchangeAlgorithm.DH_DSS:
		case KeyExchangeAlgorithm.DH_RSA:
			return factory.CreateDHKeyExchange(keyExchange);
		case KeyExchangeAlgorithm.DHE_DSS:
		case KeyExchangeAlgorithm.DHE_RSA:
			return factory.CreateDheKeyExchangeServer(keyExchange, server.GetDHConfig());
		case KeyExchangeAlgorithm.ECDH_anon:
			return factory.CreateECDHanonKeyExchangeServer(keyExchange, server.GetECDHConfig());
		case KeyExchangeAlgorithm.ECDH_ECDSA:
		case KeyExchangeAlgorithm.ECDH_RSA:
			return factory.CreateECDHKeyExchange(keyExchange);
		case KeyExchangeAlgorithm.ECDHE_ECDSA:
		case KeyExchangeAlgorithm.ECDHE_RSA:
			return factory.CreateECDheKeyExchangeServer(keyExchange, server.GetECDHConfig());
		case KeyExchangeAlgorithm.RSA:
			return factory.CreateRsaKeyExchange(keyExchange);
		case KeyExchangeAlgorithm.DHE_PSK:
			return factory.CreatePskKeyExchangeServer(keyExchange, server.GetPskIdentityManager(), server.GetDHConfig(), null);
		case KeyExchangeAlgorithm.ECDHE_PSK:
			return factory.CreatePskKeyExchangeServer(keyExchange, server.GetPskIdentityManager(), null, server.GetECDHConfig());
		case KeyExchangeAlgorithm.PSK:
		case KeyExchangeAlgorithm.RSA_PSK:
			return factory.CreatePskKeyExchangeServer(keyExchange, server.GetPskIdentityManager(), null, null);
		case KeyExchangeAlgorithm.SRP:
		case KeyExchangeAlgorithm.SRP_DSS:
		case KeyExchangeAlgorithm.SRP_RSA:
			return factory.CreateSrpKeyExchangeServer(keyExchange, server.GetSrpLoginParameters());
		default:
			/*
			 * Note: internal error here; the TlsProtocol implementation verifies that the
			 * server-selected cipher suite was in the list of client-offered cipher suites, so if
			 * we now can't produce an implementation, we shouldn't have offered it!
			 */
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	internal static TlsKeyExchange InitKeyExchangeClient(TlsClientContext clientContext, TlsClient client) {
		SecurityParameters securityParameters = clientContext.GetSecurityParametersHandshake();
		TlsKeyExchange keyExchange = CreateKeyExchangeClient(client, securityParameters.KeyExchangeAlgorithm);
		keyExchange.Init(clientContext);
		return keyExchange;
	}

	internal static TlsKeyExchange InitKeyExchangeServer(TlsServerContext serverContext, TlsServer server) {
		SecurityParameters securityParameters = serverContext.GetSecurityParametersHandshake();
		TlsKeyExchange keyExchange = CreateKeyExchangeServer(server, securityParameters.KeyExchangeAlgorithm);
		keyExchange.Init(serverContext);
		return keyExchange;
	}

	internal static TlsCipher InitCipher(TlsContext context) {
		/*
		 * The parameters in force, not specifically the handshake ones: a DTLS 1.3 key update builds a
		 * cipher after the handshake has completed, when only the connection parameters remain. During a
		 * handshake this returns the same object getSecurityParametersHandshake() did, so no (D)TLS 1.2 or
		 * TLS 1.3 caller sees any difference.
		 */
		SecurityParameters securityParameters = context.SecurityParameters;
		int cipherSuite = securityParameters.CipherSuite;
		int encryptionAlgorithm = GetEncryptionAlgorithm(cipherSuite);
		int macAlgorithm = GetMacAlgorithm(cipherSuite);
		if (encryptionAlgorithm < 0 || macAlgorithm < 0) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		/*
		 * Every (D)TLS 1.2-and-earlier handshake, full or resumed, passes through here exactly once
		 * with the master secret established, which is what RFC 9850 2.2 reports. TLS 1.3 arrives
		 * here too, from establish13TrafficSecrets, and is discarded on the other side.
		 */
		KeyLog.LogMasterSecret(context);
		return context.Crypto.CreateCipher(new TlsCryptoParameters(context), encryptionAlgorithm, macAlgorithm);
	}

	/*
	 * Check the signature algorithm for certificates in the peer's CertPath as specified in RFC
	 * 5246 7.4.2, 7.4.4, 7.4.6 and similar rules for earlier TLS versions. The supplied CertPath
	 * should include the trust anchor (its signature algorithm isn't checked, but in the general
	 * case checking a certificate requires the issuer certificate).
	 *
	 * @throws IOException
	 *             if any certificate in the CertPath (excepting the trust anchor) has a signature
	 *             algorithm that is not one of the locally supported signature algorithms.
	 */
	public static void CheckPeerSigAlgs(TlsContext context, TlsCertificate[] peerCertPath) {
		if (context.IsServer) {
			CheckSigAlgOfClientCerts(context, peerCertPath);
		}
		else {
			CheckSigAlgOfServerCerts(context, peerCertPath);
		}
	}

	private static void CheckSigAlgOfClientCerts(TlsContext context, TlsCertificate[] clientCertPath) {
		SecurityParameters securityParameters = context.GetSecurityParametersHandshake();
		short[] clientCertTypes = securityParameters.ClientCertTypes;
		Vector<object> serverSigAlgsCert = Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ServerSigAlgsCert, (Vector<object>)null);
		int trustAnchorPos = clientCertPath.Length - 1;
		for (int i = 0; i < trustAnchorPos; ++i) {
			TlsCertificate subjectCert = clientCertPath[i];
			TlsCertificate issuerCert = clientCertPath[i + 1];
			SignatureAndHashAlgorithm sigAndHashAlg = GetCertSigAndHashAlg(subjectCert, issuerCert);
			bool valid = false;
			if (null == sigAndHashAlg) {
				// We don't recognize the 'signatureAlgorithm' of the certificate
			}
			else if (null == serverSigAlgsCert) {
				// TODO Review this (legacy) logic with RFC 4346 (7.4?.2?)
				if (null != clientCertTypes) {
					for (int j = 0; j < clientCertTypes.Length; ++j) {
						short signatureAlgorithm = GetLegacySignatureAlgorithmClientCert(clientCertTypes[j]);
						if (sigAndHashAlg.Signature == signatureAlgorithm) {
							valid = true;
							break;
						}
					}
				}
			}
			else {
				/*
				 * RFC 5246 7.4.4 Any certificates provided by the client MUST be signed using a
				 * hash/signature algorithm pair found in supported_signature_algorithms.
				 */
				valid = ContainsSignatureAlgorithm(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(serverSigAlgsCert), sigAndHashAlg);
			}
			if (!valid) {
				throw new TlsFatalAlert(AlertDescription.bad_certificate);
			}
		}
	}

	private static void CheckSigAlgOfServerCerts(TlsContext context, TlsCertificate[] serverCertPath) {
		SecurityParameters securityParameters = context.GetSecurityParametersHandshake();
		Vector<object> clientSigAlgsCert = Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ClientSigAlgsCert, (Vector<object>)null);
		Vector<object> clientSigAlgs = Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ClientSigAlgs, (Vector<object>)null);
		/*
		 * NOTE: For TLS 1.2, we'll check 'signature_algorithms' too (if it's distinct), since
		 * there's no way of knowing whether the server understood 'signature_algorithms_cert'.
		 */
		if (clientSigAlgs == clientSigAlgsCert || IsTlsV13(securityParameters.NegotiatedVersion)) {
			clientSigAlgs = null;
		}
		int trustAnchorPos = serverCertPath.Length - 1;
		for (int i = 0; i < trustAnchorPos; ++i) {
			TlsCertificate subjectCert = serverCertPath[i];
			TlsCertificate issuerCert = serverCertPath[i + 1];
			SignatureAndHashAlgorithm sigAndHashAlg = GetCertSigAndHashAlg(subjectCert, issuerCert);
			bool valid = false;
			if (null == sigAndHashAlg) {
				// We don't recognize the 'signatureAlgorithm' of the certificate
			}
			else if (null == clientSigAlgsCert) {
				/*
				 * RFC 4346 7.4.2. Unless otherwise specified, the signing algorithm for the
				 * certificate MUST be the same as the algorithm for the certificate key.
				 */
				short signatureAlgorithm = GetLegacySignatureAlgorithmServerCert(securityParameters.KeyExchangeAlgorithm);
				valid = (signatureAlgorithm == sigAndHashAlg.Signature);
			}
			else {
				/*
				 * RFC 5246 7.4.2. If the client provided a "signature_algorithms" extension, then
				 * all certificates provided by the server MUST be signed by a hash/signature algorithm
				 * pair that appears in that extension.
				 */
				valid = ContainsSignatureAlgorithm(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(clientSigAlgsCert), sigAndHashAlg) || (null != clientSigAlgs && ContainsSignatureAlgorithm(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(clientSigAlgs), sigAndHashAlg));
			}
			if (!valid) {
				throw new TlsFatalAlert(AlertDescription.bad_certificate);
			}
		}
	}

	internal static void CheckTlsFeatures(TlsClientContext clientContext, TlsServerCertificate serverCertificate, Hashtable<object, object> clientExtensions, Hashtable<object, object> serverExtensions) {
		/*
		 * RFC 7633 4.3.3. A client MUST treat a certificate with a TLS feature extension as an
		 * invalid certificate if the features offered by the server do not contain all features
		 * present in both the client's ClientHello message and the TLS feature extension.
		 */
		Certificate certificate = serverCertificate.Certificate;
		if (certificate.IsEmpty) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		CertificateEntry eeEntry = certificate.GetCertificateEntryAt(0);
		byte[] tlsFeatures = eeEntry.Certificate.GetExtension(TlsObjectIdentifiers.id_pe_tlsfeature);
		if (tlsFeatures == null) {
			return;
		}
		// TODO[tls] Proper ASN.1 type class for this extension?
		Asn1Object tlsFeaturesObj = ReadAsn1Object(tlsFeatures);
		if (!(tlsFeaturesObj is Asn1Sequence)) {
			throw new TlsFatalAlert(AlertDescription.bad_certificate, "Server certificate has invalid TLS Features extension");
		}
		Asn1Sequence tlsFeaturesSeq = (Asn1Sequence)tlsFeaturesObj;
		for (int i = 0; i < tlsFeaturesSeq.Count; ++i) {
			if (!(tlsFeaturesSeq.GetObjectAt(i) is DerInteger)) {
				throw new TlsFatalAlert(AlertDescription.bad_certificate, "Server certificate has invalid TLS Features extension");
			}
		}
		RequireDerEncoding(tlsFeaturesSeq, tlsFeatures);
		bool isTLSv13 = IsTlsV13(clientContext);
		bool mustStaple = false;
		Hashtable<object, object> eeExtensions = Org.BouncyCastle.Sharpen.NetCollections.From(eeEntry.Extensions, (Hashtable<object, object>)null);
		for (int i = 0; i < tlsFeaturesSeq.Count; ++i) {
			BigInteger tlsExtension = ((DerInteger)tlsFeaturesSeq.GetObjectAt(i)).Value;
			if (tlsExtension.Signum() < 0 || tlsExtension.BitLength() > 16) {
				// Feature has invalid value - couldn't legally appear in ClientHello extensions
				continue;
			}
			int extensionType = tlsExtension.IntValue();
			int? extensionTypeKey = Integers.ValueOf(extensionType);
			if (!HasExtension(clientExtensions, extensionTypeKey)) {
				// Feature only in force if actually in ClientHello extensions
				continue;
			}
			if (isTLSv13 && ExtensionType.IsRecognized(extensionType)) {
				if (!IsPermittedExtensionType13(HandshakeType.client_hello, extensionType)) {
					// Feature not in force if extension not relevant to negotiated version
					continue;
				}
				// Note that no stapling extensions are skipped here
				if (IsPermittedExtensionType13(HandshakeType.server_hello, extensionType)) {
					// Feature not checked for TLS 1.3 ServerHello extensions - existing permitted extensions are
					// either not relevant to server certificate authentication, or always added. Revisit this if
					// one that is relevant becomes permitted there (e.g. tls_cert_with_extern_psk, RFC 8773).
					continue;
				}
			}
			// We now consider the feature requirement to be "in force" - check it's satisfied
			if (ExtensionType.status_request == extensionType || ExtensionType.status_request_v2 == extensionType) {
				mustStaple = true;
			}
			if (HasExtension(serverExtensions, extensionTypeKey)) {
				// Feature satisfied by the ServerHello extensions (EncryptedExtensions in TLS 1.3)
				continue;
			}
			if (HasExtension(eeExtensions, extensionTypeKey)) {
				// Feature satisfied by the CertificateEntry extensions (only in TLS 1.3+)
				continue;
			}
			throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Server extensions missing TLS Feature " + ExtensionType.GetText(extensionType));
		}
		if (mustStaple) {
			CertificateStatus certificateStatus = serverCertificate.CertificateStatus;
			if (certificateStatus == null || !certificateStatus.HasLeafResponse()) {
				throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Server failed TLS Feature 'Must-Staple'");
			}
		}
	}

	internal static void ProcessClientCertificate(TlsServerContext serverContext, Certificate clientCertificate, TlsKeyExchange keyExchange, TlsServer server) {
		SecurityParameters securityParameters = serverContext.GetSecurityParametersHandshake();
		if (null != securityParameters.PeerCertificate) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		bool isTLSv13 = IsTlsV13(securityParameters.NegotiatedVersion);
		if (isTLSv13) {
			// 'keyExchange' not used
		}
		else if (clientCertificate.IsEmpty) {
			/*
			 * NOTE: We tolerate SSLv3 clients sending an empty chain, although "If no suitable
			 * certificate is available, the client should send a no_certificate alert instead".
			 */
			keyExchange.SkipClientCredentials();
		}
		else {
			keyExchange.ProcessClientCertificate(clientCertificate);
		}
		securityParameters.peerCertificate = clientCertificate;
		/*
		 * RFC 5246 7.4.6. If the client does not send any certificates, the server MAY at its
		 * discretion either continue the handshake without client authentication, or respond with a
		 * fatal handshake_failure alert. Also, if some aspect of the certificate chain was
		 * unacceptable (e.g., it was not signed by a known, trusted CA), the server MAY at its
		 * discretion either continue the handshake (considering the client unauthenticated) or send
		 * a fatal alert.
		 */
		server.NotifyClientCertificate(clientCertificate);
	}

	internal static void ProcessServerCertificate(TlsClientContext clientContext, CertificateStatus serverCertificateStatus, TlsKeyExchange keyExchange, TlsAuthentication clientAuthentication, Hashtable<object, object> clientExtensions, Hashtable<object, object> serverExtensions) {
		SecurityParameters securityParameters = clientContext.GetSecurityParametersHandshake();
		bool isTLSv13 = IsTlsV13(securityParameters.NegotiatedVersion);
		if (null == clientAuthentication) {
			if (isTLSv13) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			if (securityParameters.IsRenegotiating()) {
				throw new TlsFatalAlert(AlertDescription.handshake_failure);
			}
			// There was no server certificate message; check it's OK
			keyExchange.SkipServerCredentials();
			securityParameters.tlsServerEndPoint = EmptyBytes;
			return;
		}
		Certificate serverCertificate = securityParameters.PeerCertificate;
		CertificateStatus certificateStatus;
		CertificateStatus[] certificateStatuses;
		if (isTLSv13) {
			/*
			 * RFC 8446 4.4.2.1: there is no "certificate_status" message - each response arrived in
			 * an extension of the CertificateEntry carrying the certificate it answers for.
			 */
			certificateStatuses = Read13CertificateStatuses(clientContext, serverCertificate);
			certificateStatus = certificateStatuses.Length < 1 ? null : certificateStatuses[0];
		}
		else {
			keyExchange.ProcessServerCertificate(serverCertificate);
			certificateStatus = serverCertificateStatus;
			certificateStatuses = SpreadCertificateStatus(serverCertificate, serverCertificateStatus);
		}
		TlsServerCertificate tlsServerCertificate = new TlsServerCertificateImpl(serverCertificate, certificateStatus, certificateStatuses);
		CheckTlsFeatures(clientContext, tlsServerCertificate, clientExtensions, serverExtensions);
		clientAuthentication.NotifyServerCertificate(tlsServerCertificate);
	}

	internal static SignatureAndHashAlgorithm GetCertSigAndHashAlg(TlsCertificate subjectCert, TlsCertificate issuerCert) {
		string sigAlgOID = subjectCert.SigAlgOid;
		if (null != sigAlgOID) {
			if (!PkcsObjectIdentifiers.IdRsassaPss.Id.Equals(sigAlgOID)) {
				return (SignatureAndHashAlgorithm)CERT_SIG_ALG_OIDS.Get(sigAlgOID);
			}
			RsassapsSparams pssParams = RsassapsSparams.GetInstance(subjectCert.GetSigAlgParams());
			if (null != pssParams) {
				DerObjectIdentifier hashOID = pssParams.GetHashAlgorithm().Algorithm;
				if (NistObjectIdentifiers.IdSha256.Equals(hashOID)) {
					if (issuerCert.SupportsSignatureAlgorithmCA(SignatureAlgorithm.rsa_pss_pss_sha256)) {
						return SignatureAndHashAlgorithm.rsa_pss_pss_sha256;
					}
					else if (issuerCert.SupportsSignatureAlgorithmCA(SignatureAlgorithm.rsa_pss_rsae_sha256)) {
						return SignatureAndHashAlgorithm.rsa_pss_rsae_sha256;
					}
				}
				else if (NistObjectIdentifiers.IdSha384.Equals(hashOID)) {
					if (issuerCert.SupportsSignatureAlgorithmCA(SignatureAlgorithm.rsa_pss_pss_sha384)) {
						return SignatureAndHashAlgorithm.rsa_pss_pss_sha384;
					}
					else if (issuerCert.SupportsSignatureAlgorithmCA(SignatureAlgorithm.rsa_pss_rsae_sha384)) {
						return SignatureAndHashAlgorithm.rsa_pss_rsae_sha384;
					}
				}
				else if (NistObjectIdentifiers.IdSha512.Equals(hashOID)) {
					if (issuerCert.SupportsSignatureAlgorithmCA(SignatureAlgorithm.rsa_pss_pss_sha512)) {
						return SignatureAndHashAlgorithm.rsa_pss_pss_sha512;
					}
					else if (issuerCert.SupportsSignatureAlgorithmCA(SignatureAlgorithm.rsa_pss_rsae_sha512)) {
						return SignatureAndHashAlgorithm.rsa_pss_rsae_sha512;
					}
				}
			}
		}
		return null;
	}

	internal static CertificateRequest ValidateCertificateRequest(CertificateRequest certificateRequest, TlsKeyExchange keyExchange) {
		short[] validClientCertificateTypes = keyExchange.GetClientCertificateTypes();
		if (IsNullOrEmpty(validClientCertificateTypes)) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		certificateRequest = NormalizeCertificateRequest(certificateRequest, validClientCertificateTypes);
		if (certificateRequest == null) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		return certificateRequest;
	}

	internal static CertificateRequest NormalizeCertificateRequest(CertificateRequest certificateRequest, short[] validClientCertificateTypes) {
		if (ContainsAll(validClientCertificateTypes, certificateRequest.CertificateTypes)) {
			return certificateRequest;
		}
		short[] retained = RetainAll(certificateRequest.CertificateTypes, validClientCertificateTypes);
		if (retained.Length < 1) {
			return null;
		}
		// TODO Filter for unique sigAlgs/CAs only
		return new CertificateRequest(retained, Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(Org.BouncyCastle.Sharpen.NetCollections.From(certificateRequest.SupportedSignatureAlgorithms, (Vector<object>)null)), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Asn1.X509.X509Name>(Org.BouncyCastle.Sharpen.NetCollections.From(certificateRequest.CertificateAuthorities, (Vector<object>)null)));
	}

	internal static bool Contains(short[] buf, int off, int len, short value) {
		for (int i = 0; i < len; ++i) {
			if (value == buf[off + i]) {
				return true;
			}
		}
		return false;
	}

	internal static bool Contains(int[] buf, int off, int len, int value) {
		for (int i = 0; i < len; ++i) {
			if (value == buf[off + i]) {
				return true;
			}
		}
		return false;
	}

	internal static bool ContainsAll(short[] container, short[] elements) {
		for (int i = 0; i < elements.Length; ++i) {
			if (!Arrays.Contains(container, elements[i])) {
				return false;
			}
		}
		return true;
	}

	internal static bool ContainsNot(short[] buf, int off, int len, short value) {
		for (int i = 0; i < len; ++i) {
			if (value != buf[off + i]) {
				return true;
			}
		}
		return false;
	}

	internal static short[] RetainAll(short[] retainer, short[] elements) {
		short[] retained = new short[JavaMath.Min(retainer.Length, elements.Length)];
		int count = 0;
		for (int i = 0; i < elements.Length; ++i) {
			if (Arrays.Contains(retainer, elements[i])) {
				retained[count++] = elements[i];
			}
		}
		return Truncate(retained, count);
	}

	internal static short[] Truncate(short[] a, int n) {
		if (n >= a.Length) {
			return a;
		}
		short[] t = new short[n];
		JavaSystem.Arraycopy(a, 0, t, 0, n);
		return t;
	}

	internal static int[] Truncate(int[] a, int n) {
		if (n >= a.Length) {
			return a;
		}
		int[] t = new int[n];
		JavaSystem.Arraycopy(a, 0, t, 0, n);
		return t;
	}

	internal static TlsCredentialedAgreement RequireAgreementCredentials(TlsCredentials credentials) {
		if (credentials is TlsCredentialedAgreement) {
			return (TlsCredentialedAgreement)credentials;
		}
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	internal static TlsCredentialedDecryptor RequireDecryptorCredentials(TlsCredentials credentials) {
		if (credentials is TlsCredentialedDecryptor) {
			return (TlsCredentialedDecryptor)credentials;
		}
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	internal static TlsCredentialedSigner RequireSignerCredentials(TlsCredentials credentials) {
		if (credentials is TlsCredentialedSigner) {
			return (TlsCredentialedSigner)credentials;
		}
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	private static void CheckClientCertificateType(CertificateRequest certificateRequest, short clientCertificateType, short alertDescription) {
		if (clientCertificateType < 0 || !Arrays.Contains(certificateRequest.CertificateTypes, clientCertificateType)) {
			throw new TlsFatalAlert(alertDescription);
		}
	}

	private static void CheckDowngradeMarker(byte[] randomBlock, byte[] downgradeMarker) {
		int len = downgradeMarker.Length;
		if (ConstantTimeAreEqual(len, downgradeMarker, 0, randomBlock, randomBlock.Length - len)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
	}

	internal static void CheckDowngradeMarker(ProtocolVersion version, byte[] randomBlock) {
		version = version.GetEquivalentTlsVersion();
		if (version.IsEqualOrEarlierVersionOf(ProtocolVersion.TLSv11)) {
			CheckDowngradeMarker(randomBlock, DOWNGRADE_TLS11);
		}
		if (version.IsEqualOrEarlierVersionOf(ProtocolVersion.TLSv12)) {
			CheckDowngradeMarker(randomBlock, DOWNGRADE_TLS12);
		}
	}

	internal static void WriteDowngradeMarker(ProtocolVersion version, byte[] randomBlock) {
		version = version.GetEquivalentTlsVersion();
		byte[] marker;
		if (ProtocolVersion.TLSv12 == version) {
			marker = DOWNGRADE_TLS12;
		}
		else if (version.IsEqualOrEarlierVersionOf(ProtocolVersion.TLSv11)) {
			marker = DOWNGRADE_TLS11;
		}
		else {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		JavaSystem.Arraycopy(marker, 0, randomBlock, randomBlock.Length - marker.Length, marker.Length);
	}

	private static bool AreCertificatesEqual(Certificate a, Certificate b) {
		int length = a.Length;
		if (b.Length == length) {
			try {
				for (int i = 0; i < length; ++i) {
					TlsCertificate ai = a.GetCertificateAt(i);
					TlsCertificate bi = b.GetCertificateAt(i);
					if (!Arrays.AreEqual(ai.GetEncoded(), bi.GetEncoded())) {
						return false;
					}
				}
				return true;
			}
			catch (System.IO.IOException e) {
			}
		}
		return false;
	}

	private static bool IsSafeRenegotiationServerCertificate(TlsClientContext clientContext, Certificate serverCertificate) {
		SecurityParameters securityParametersConnection = clientContext.GetSecurityParametersConnection();
		if (securityParametersConnection != null) {
			Certificate previousCertificate = securityParametersConnection.PeerCertificate;
			if (null != previousCertificate) {
				return AreCertificatesEqual(previousCertificate, serverCertificate);
			}
		}
		return false;
	}

	internal static TlsAuthentication ReceiveServerCertificate(TlsClientContext clientContext, TlsClient client, ByteArrayInputStream buf) {
		SecurityParameters securityParameters = clientContext.GetSecurityParametersHandshake();
		if (KeyExchangeAlgorithm.IsAnonymous(securityParameters.KeyExchangeAlgorithm) || null != securityParameters.PeerCertificate) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		ByteArrayOutputStream endPointHash = new ByteArrayOutputStream();
		Certificate.ParseOptions options = (new Certificate.ParseOptions()).SetCertificateType(securityParameters.ServerCertificateType).SetMaxChainLength(client.GetMaxCertificateChainLength());
		Certificate serverCertificate = Certificate.Parse(options, clientContext, buf, endPointHash);
		TlsProtocol.AssertEmpty(buf);
		if (serverCertificate.IsEmpty) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		if (securityParameters.IsRenegotiating() && !IsSafeRenegotiationServerCertificate(clientContext, serverCertificate)) {
			throw new TlsFatalAlert(AlertDescription.certificate_unknown, "Server certificate changed unsafely in renegotiation handshake");
		}
		securityParameters.peerCertificate = serverCertificate;
		securityParameters.tlsServerEndPoint = endPointHash.ToByteArray();
		TlsAuthentication authentication = client.GetAuthentication();
		if (null == authentication) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return authentication;
	}

	internal static TlsAuthentication Receive13ServerCertificate(TlsClientContext clientContext, TlsClient client, Hashtable<object, object> clientExtensions, ByteArrayInputStream buf) {
		SecurityParameters securityParameters = clientContext.GetSecurityParametersHandshake();
		if (null != securityParameters.PeerCertificate) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message);
		}
		Certificate.ParseOptions options = (new Certificate.ParseOptions()).SetCertificateType(securityParameters.ServerCertificateType).SetMaxChainLength(client.GetMaxCertificateChainLength());
		Certificate serverCertificate = Certificate.Parse(options, clientContext, buf, (System.IO.Stream)null);
		TlsProtocol.AssertEmpty(buf);
		if (serverCertificate.GetCertificateRequestContext().Length > 0) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		if (serverCertificate.IsEmpty) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		Check13CertificateEntryExtensions(serverCertificate, clientExtensions);
		securityParameters.peerCertificate = serverCertificate;
		securityParameters.tlsServerEndPoint = null;
		TlsAuthentication authentication = client.GetAuthentication();
		if (null == authentication) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return authentication;
	}

	internal static TlsAuthentication Skip13ServerCertificate(TlsClientContext clientContext) {
		SecurityParameters securityParameters = clientContext.GetSecurityParametersHandshake();
		if (null != securityParameters.PeerCertificate) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		securityParameters.peerCertificate = null;
		securityParameters.tlsServerEndPoint = null;
		return null;
	}

	public static bool ContainsNonAscii(byte[] bs) {
		for (int i = 0; i < bs.Length; ++i) {
			int c = bs[i] & 0xFF;
			;
			if (c >= 0x80) {
				return true;
			}
		}
		return false;
	}

	public static bool ContainsNonAscii(string s) {
		for (int i = 0; i < s.Length; ++i) {
			int c = s[i];
			if (c >= 0x80) {
				return true;
			}
		}
		return false;
	}

	internal static Hashtable<object, object> AddKeyShareToClientHello(TlsClientContext clientContext, TlsClient client, Hashtable<object, object> clientExtensions) {
		/*
		 * RFC 8446 9.2. If containing a "supported_groups" extension, it MUST also contain a
		 * "key_share" extension, and vice versa. An empty KeyShare.client_shares vector is
		 * permitted.
		 */
		if (!IsTlsV13(clientContext.ClientVersion) || !clientExtensions.ContainsKey(TlsExtensionsUtilities.EXT_supported_groups)) {
			return null;
		}
		int[] supportedGroups = TlsExtensionsUtilities.GetSupportedGroupsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions));
		Vector<object> keyShareGroups = Org.BouncyCastle.Sharpen.NetCollections.From(client.GetEarlyKeyShareGroups(), (Vector<object>)null);
		Hashtable<object, object> clientAgreements = new Hashtable<object, object>(3);
		Vector<object> clientShares = new Vector<object>(2);
		CollectKeyShares(clientContext.Crypto, supportedGroups, keyShareGroups, clientAgreements, clientShares);
		// TODO[tls13-psk] When clientShares empty, consider not adding extension if pre_shared_key in use
		TlsExtensionsUtilities.AddKeyShareClientHello(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.KeyShareEntry>(clientShares));
		return clientAgreements;
	}

	internal static Hashtable<object, object> AddKeyShareToClientHelloRetry(TlsClientContext clientContext, Hashtable<object, object> clientExtensions, int keyShareGroup) {
		int[] supportedGroups = new int[] { keyShareGroup };
		Vector<object> keyShareGroups = VectorOfSingle(Integers.ValueOf(keyShareGroup));
		Hashtable<object, object> clientAgreements = new Hashtable<object, object>(1, 1.0f);
		Vector<object> clientShares = new Vector<object>(1);
		CollectKeyShares(clientContext.Crypto, supportedGroups, keyShareGroups, clientAgreements, clientShares);
		TlsExtensionsUtilities.AddKeyShareClientHello(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.KeyShareEntry>(clientShares));
		if (clientAgreements.IsEmpty() || clientShares.IsEmpty()) {
			// NOTE: Probable cause is declaring an unsupported NamedGroup in supported_groups extension
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return clientAgreements;
	}

	private static void CollectKeyShares(TlsCrypto crypto, int[] supportedGroups, Vector<object> keyShareGroups, Hashtable<object, object> clientAgreements, Vector<object> clientShares) {
		if (IsNullOrEmpty(supportedGroups)) {
			return;
		}
		if (null == keyShareGroups || keyShareGroups.IsEmpty()) {
			return;
		}
		for (int i = 0; i < supportedGroups.Length; ++i) {
			int supportedGroup = supportedGroups[i];
			int? supportedGroupElement = Integers.ValueOf(supportedGroup);
			if (!keyShareGroups.Contains(supportedGroupElement) || clientAgreements.ContainsKey(supportedGroupElement)) {
				continue;
			}
			TlsAgreement agreement = CreateKeyShare(crypto, supportedGroup, false);
			if (agreement != null) {
				byte[] key_exchange = agreement.GenerateEphemeral();
				KeyShareEntry clientShare = new KeyShareEntry(supportedGroup, key_exchange);
				clientShares.AddElement(clientShare);
				clientAgreements.Put(supportedGroupElement, agreement);
			}
		}
	}

	internal static TlsAgreement CreateKeyShare(TlsCrypto crypto, int keyShareGroup, bool isServer) {
		if (!NamedGroup.RefersToASpecificHybrid(keyShareGroup)) {
			return CreateKeyShareSimple(crypto, keyShareGroup, isServer);
		}
		int hybridFirst = NamedGroup.GetHybridFirst(keyShareGroup);
		TlsAgreement firstAgreement = CreateKeyShareSimple(crypto, hybridFirst, isServer);
		if (firstAgreement == null) {
			return null;
		}
		int hybridSecond = NamedGroup.GetHybridSecond(keyShareGroup);
		TlsAgreement secondAgreement = CreateKeyShareSimple(crypto, hybridSecond, isServer);
		if (secondAgreement == null) {
			return null;
		}
		int peerValueSplit = isServer ? NamedGroup.GetHybridSplitClientShare(hybridFirst) : NamedGroup.GetHybridSplitServerShare(hybridFirst);
		return new TlsHybridAgreement(crypto, firstAgreement, secondAgreement, peerValueSplit);
	}

	private static TlsAgreement CreateKeyShareSimple(TlsCrypto crypto, int keyShareGroup, bool isServer) {
		if (crypto.HasNamedGroup(keyShareGroup)) {
			if (NamedGroup.RefersToAnECDHCurve(keyShareGroup)) {
				if (crypto.HasECDHAgreement()) {
					return crypto.CreateECDomain(new TlsECConfig(keyShareGroup)).CreateECDH();
				}
			}
			else if (NamedGroup.RefersToASpecificFiniteField(keyShareGroup)) {
				if (crypto.HasDHAgreement()) {
					return crypto.CreateDHDomain(new TlsDHConfig(keyShareGroup, true)).CreateDH();
				}
			}
			else if (NamedGroup.RefersToASpecificKem(keyShareGroup)) {
				if (crypto.HasKemAgreement()) {
					return crypto.CreateKemDomain(new TlsKemConfig(keyShareGroup, isServer)).CreateKem();
				}
			}
		}
		return null;
	}

	internal static KeyShareEntry FindEarlyKeyShare(Vector<object> clientShares, int keyShareGroup) {
		if (null != clientShares) {
			for (int i = 0; i < clientShares.Size(); ++i) {
				KeyShareEntry clientShare = (KeyShareEntry)clientShares.ElementAt(i);
				if (null != clientShare && clientShare.NamedGroup == keyShareGroup) {
					return clientShare;
				}
			}
		}
		return null;
	}

	internal static KeyShareEntry GetRetryKeyShare(Vector<object> clientShares, int keyShareGroup) {
		if (null != clientShares && 1 == clientShares.Size()) {
			KeyShareEntry clientShare = (KeyShareEntry)clientShares.ElementAt(0);
			if (null != clientShare && clientShare.NamedGroup == keyShareGroup) {
				return clientShare;
			}
		}
		return null;
	}

	internal static int SelectKeyShareGroup(TlsCrypto crypto, ProtocolVersion negotiatedVersion, int[] clientSupportedGroups, int[] serverSupportedGroups, bool useServerOrder) {
		if (!IsNullOrEmpty(clientSupportedGroups) && !IsNullOrEmpty(serverSupportedGroups)) {
			int[] ordered = useServerOrder ? serverSupportedGroups : clientSupportedGroups;
			int[] unordered = useServerOrder ? clientSupportedGroups : serverSupportedGroups;
			for (int i = 0; i < ordered.Length; ++i) {
				int candidate = ordered[i];
				if (Arrays.Contains(unordered, candidate) && NamedGroup.CanBeNegotiated(candidate, negotiatedVersion) && SupportsKeyShareGroup(crypto, candidate)) {
					return candidate;
				}
			}
		}
		return -1;
	}

	private static bool SupportsKeyShareGroup(TlsCrypto crypto, int keyShareGroup) {
		if (!NamedGroup.RefersToASpecificHybrid(keyShareGroup)) {
			return SupportsKeyShareGroupSimple(crypto, keyShareGroup);
		}
		return SupportsKeyShareGroupSimple(crypto, NamedGroup.GetHybridFirst(keyShareGroup)) && SupportsKeyShareGroupSimple(crypto, NamedGroup.GetHybridSecond(keyShareGroup));
	}

	private static bool SupportsKeyShareGroupSimple(TlsCrypto crypto, int keyShareGroup) {
		if (crypto.HasNamedGroup(keyShareGroup)) {
			if (NamedGroup.RefersToAnECDHCurve(keyShareGroup)) {
				return crypto.HasECDHAgreement();
			}
			else if (NamedGroup.RefersToASpecificFiniteField(keyShareGroup)) {
				return crypto.HasDHAgreement();
			}
			else if (NamedGroup.RefersToASpecificKem(keyShareGroup)) {
				return crypto.HasKemAgreement();
			}
		}
		return false;
	}

	internal static byte[] ReadEncryptedPMS(TlsContext context, InputStream input) {
		if (IsSsl(context)) {
			return Ssl3Utilities.ReadEncryptedPms(input);
		}
		return ReadOpaque16(input);
	}

	internal static void WriteEncryptedPMS(TlsContext context, byte[] encryptedPMS, OutputStream output) {
		if (IsSsl(context)) {
			Ssl3Utilities.WriteEncryptedPms(encryptedPMS, output);
		}
		else {
			WriteOpaque16(encryptedPMS, output);
		}
	}

	internal static byte[] GetSessionID(TlsSession tlsSession) {
		if (null != tlsSession) {
			byte[] sessionID = tlsSession.SessionID;
			if (null != sessionID && sessionID.Length > 0 && sessionID.Length <= 32) {
				return sessionID;
			}
		}
		return EmptyBytes;
	}

	internal static void AdjustTranscriptForRetry(TlsHandshakeHash handshakeHash) {
		byte[] clientHelloHash = GetCurrentPRFHash(handshakeHash);
		handshakeHash.Reset();
		int length = clientHelloHash.Length;
		CheckUint8(length);
		byte[] synthetic = new byte[4 + length];
		WriteUint8(HandshakeType.message_hash, synthetic, 0);
		WriteUint24(length, synthetic, 1);
		JavaSystem.Arraycopy(clientHelloHash, 0, synthetic, 4, length);
		handshakeHash.Update(synthetic, 0, synthetic.Length);
	}

	internal static TlsCredentials EstablishClientCredentials(TlsAuthentication clientAuthentication, CertificateRequest certificateRequest) {
		return ValidateCredentials(clientAuthentication.GetClientCredentials(certificateRequest));
	}

	internal static TlsCredentialedSigner Establish13ClientCredentials(TlsAuthentication clientAuthentication, CertificateRequest certificateRequest) {
		return Validate13Credentials(clientAuthentication.GetClientCredentials(certificateRequest));
	}

	internal static void EstablishClientSigAlgs(SecurityParameters securityParameters, Hashtable<object, object> clientExtensions) {
		securityParameters.clientSigAlgs = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.GetSignatureAlgorithmsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions)), (Vector<object>)null);
		securityParameters.clientSigAlgsCert = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.GetSignatureAlgorithmsCertExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions)), (Vector<object>)null);
	}

	internal static TlsCredentials EstablishServerCredentials(TlsServer server) {
		return ValidateCredentials(server.GetCredentials());
	}

	internal static TlsCredentialedSigner Establish13ServerCredentials(TlsServer server) {
		return Validate13Credentials(server.GetCredentials());
	}

	/*
	 * The OCSP staples a TLS 1.3 server attached to its Certificate message, read out per
	 * certificate: the inverse of {@link #add13CertificateStatus(Certificate, CertificateStatus)},
	 * which is how a BC server puts them there.
	 * <p/>
	 * RFC 8446 sec. 4.4.2.1 carries each response in a "status_request" extension of the
	 * CertificateEntry holding the certificate it answers for, so the result is positional -
	 * element <code>i</code> answers for certificate <code>i</code> of the chain, null where that
	 * entry carried no staple.
	 * <p/>
	 * A staple the client did not ask for is ignored rather than made a handshake failure, which is
	 * how this library has always treated an unsolicited one: RFC 8446 sec. 4.2 has a server answer
	 * only the extensions the client sent.
	 *
	 * @param certificate the Certificate message the server sent.
	 * @return one element per certificate of <code>certificate</code>, null where unstapled.
	 * @throws IOException if an entry the client asked about carries something other than an RFC 6066
	 *                     CertificateStatus of type ocsp; RFC 8446 sec. 4.4.2.1 admits nothing else,
	 *                     so this is a decode_error exactly as it is for the TLS 1.2
	 *                     "certificate_status" message.
	 */
	internal static CertificateStatus[] Read13CertificateStatuses(TlsContext context, Certificate certificate) {
		int certificateCount = certificate.Length;
		CertificateStatus[] certificateStatuses = new CertificateStatus[certificateCount];
		if (context.GetSecurityParametersHandshake().StatusRequestVersion < 1) {
			return certificateStatuses;
		}
		for (int i = 0; i < certificateCount; ++i) {
			Hashtable<object, object> extensions = Org.BouncyCastle.Sharpen.NetCollections.From(certificate.GetCertificateEntryAt(i).Extensions, (Hashtable<object, object>)null);
			byte[] extensionData = GetExtensionData(extensions, TlsExtensionsUtilities.EXT_status_request);
			if (null != extensionData) {
				certificateStatuses[i] = TlsExtensionsUtilities.ReadStatusRequestExtension13(context, extensionData);
			}
		}
		return certificateStatuses;
	}

	/*
	 * The responses of a "certificate_status" message read out per certificate, so that a caller can
	 * pair each one with the certificate it answers for whichever version was negotiated.
	 * {@link CertificateStatusType#ocsp} answers for the end-entity certificate alone, and
	 * {@link CertificateStatusType#ocsp_multi} answers positionally (RFC 6961 sec. 2.2 - the list may
	 * be shorter than the chain, and an element may be absent where no response is held).
	 *
	 * @param certificate       the Certificate message the server sent.
	 * @param certificateStatus the status message it sent, or null for none.
	 * @return one element per certificate of <code>certificate</code>, null where unstapled.
	 */
	internal static CertificateStatus[] SpreadCertificateStatus(Certificate certificate, CertificateStatus certificateStatus) {
		int certificateCount = certificate.Length;
		CertificateStatus[] certificateStatuses = new CertificateStatus[certificateCount];
		if (null != certificateStatus && certificateCount > 0) {
			switch (certificateStatus.StatusType) {
			case CertificateStatusType.ocsp:
				{
					certificateStatuses[0] = certificateStatus;
					break;
				}
			case CertificateStatusType.ocsp_multi:
				{
					Vector<object> ocspResponseList = Org.BouncyCastle.Sharpen.NetCollections.From(certificateStatus.OcspResponseList, (Vector<object>)null);
					int count = JavaMath.Min(certificateCount, ocspResponseList.Size());
					for (int i = 0; i < count; ++i) {
						OcspResponse ocspResponse = (OcspResponse)ocspResponseList.ElementAt(i);
						if (null != ocspResponse) {
							certificateStatuses[i] = new CertificateStatus(CertificateStatusType.ocsp, ocspResponse);
						}
					}
					break;
				}
			}
		}
		return certificateStatuses;
	}

	/*
	 * Attach a TLS 1.3 server's OCSP staples to the certificate they answer for. RFC 8446
	 * sec. 4.4.2.1: "In TLS 1.3, the server's OCSP information is carried in an extension in the
	 * CertificateEntry containing the associated certificate", the body of that "status_request"
	 * extension being an RFC 6066 CertificateStatus - so a single response per entry, rather than the
	 * one "certificate_status" message TLS 1.2 sends for the whole chain.
	 * <p/>
	 * The status a {@link TlsServer} returns is taken in the shape the 1.2 callback already defines:
	 * {@link CertificateStatusType#ocsp} answers for the end-entity certificate alone, and
	 * {@link CertificateStatusType#ocsp_multi} answers positionally, entry <code>i</code> of its list
	 * for certificate <code>i</code> of the chain, with a null entry wherever there is no response.
	 * An entry the server has already given a "status_request" extension of its own is left as it
	 * stands, so an implementation that attaches its staples to the {@link Certificate} its
	 * credentials supply - which was the only way to do this before - keeps working unchanged.
	 * <p/>
	 * A response too large for the entry to carry is dropped rather than attached; see
	 * {@link #fitsCertificateEntry(Hashtable, byte[])}.
	 *
	 * @param certificate       the Certificate message the server is about to send.
	 * @param certificateStatus the status to distribute across it, or null for none.
	 * @return the Certificate to send, which is <code>certificate</code> itself when there is
	 *         nothing to add.
	 */
	internal static Certificate Add13CertificateStatus(Certificate certificate, CertificateStatus certificateStatus) {
		if (null == certificateStatus || null == certificate || certificate.IsEmpty) {
			return certificate;
		}
		int certificateCount = certificate.Length;
		Vector<object> ocspResponseList;
		switch (certificateStatus.StatusType) {
		case CertificateStatusType.ocsp:
			ocspResponseList = VectorOfSingle(certificateStatus.OcspResponse);
			break;
		case CertificateStatusType.ocsp_multi:
			ocspResponseList = Org.BouncyCastle.Sharpen.NetCollections.From(certificateStatus.OcspResponseList, (Vector<object>)null);
			break;
		default:
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		if (ocspResponseList.Size() > certificateCount) {
			throw new TlsFatalAlert(AlertDescription.internal_error, "'certificateStatus' has more responses than the certificate chain has certificates");
		}
		CertificateEntry[] certificateEntryList = new CertificateEntry[certificateCount];
		bool anyStaple = false;
		for (int i = 0; i < certificateCount; ++i) {
			CertificateEntry certificateEntry = certificate.GetCertificateEntryAt(i);
			Hashtable<object, object> extensions = Org.BouncyCastle.Sharpen.NetCollections.From(certificateEntry.Extensions, (Hashtable<object, object>)null);
			OcspResponse ocspResponse = i < ocspResponseList.Size() ? (OcspResponse)ocspResponseList.ElementAt(i) : null;
			if (null != ocspResponse && !HasExtension(extensions, TlsExtensionsUtilities.EXT_status_request)) {
				byte[] extensionData = TlsExtensionsUtilities.CreateStatusRequestExtension13(new CertificateStatus(CertificateStatusType.ocsp, ocspResponse));
				if (FitsCertificateEntry(extensions, extensionData)) {
					extensions = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.EnsureExtensionsInitialised(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(null == extensions ? null : new Hashtable<object, object>(extensions))), (Hashtable<object, object>)null);
					extensions.Put(TlsExtensionsUtilities.EXT_status_request, extensionData);
					certificateEntry = new CertificateEntry(certificateEntry.Certificate, Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions));
					anyStaple = true;
				}
			}
			certificateEntryList[i] = certificateEntry;
		}
		if (!anyStaple) {
			return certificate;
		}
		return new Certificate(certificate.CertificateType, certificate.GetCertificateRequestContext(), certificateEntryList);
	}

	/*
	 * Whether a "status_request" extension with this body can still be added to a CertificateEntry
	 * carrying <code>extensions</code>. {@link Certificate#encode} writes an entry's whole extensions
	 * block with {@link #writeOpaque16}, and each extension costs its body plus four bytes of type
	 * and length, so a large enough OCSP response overflows it.
	 * <p/>
	 * Nothing bounds an OCSP response to a size that would rule this out - the responder chooses what
	 * it sends, and it may carry a certificate chain of its own - so the one that does not fit is a
	 * staple to drop rather than a handshake to fail. Stapling is an optimisation; a handshake
	 * proceeds without it, and failing at encode time would turn an oversized response into a dead
	 * connection.
	 */
	private static bool FitsCertificateEntry(Hashtable<object, object> extensions, byte[] extensionData) {
		long length = 4L + extensionData.Length;
		if (null != extensions) {
			Enumeration<object> e = extensions.Elements();
			while (e.HasMoreElements()) {
				length += 4L + ((byte[])e.NextElement()).Length;
			}
		}
		return IsValidUint16(length);
	}

	internal static void EstablishServerSigAlgs(SecurityParameters securityParameters, CertificateRequest certificateRequest) {
		securityParameters.clientCertTypes = certificateRequest.CertificateTypes;
		securityParameters.serverSigAlgs = Org.BouncyCastle.Sharpen.NetCollections.From(certificateRequest.SupportedSignatureAlgorithms, (Vector<object>)null);
		securityParameters.serverSigAlgsCert = Org.BouncyCastle.Sharpen.NetCollections.From(certificateRequest.SupportedSignatureAlgorithmsCert, (Vector<object>)null);
		if (null == Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ServerSigAlgsCert, (Vector<object>)null)) {
			securityParameters.serverSigAlgsCert = Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ServerSigAlgs, (Vector<object>)null);
		}
	}

	internal static TlsCredentials ValidateCredentials(TlsCredentials credentials) {
		if (null != credentials) {
			int count = 0;
			count += (credentials is TlsCredentialedAgreement) ? 1 : 0;
			count += (credentials is TlsCredentialedDecryptor) ? 1 : 0;
			count += (credentials is TlsCredentialedSigner) ? 1 : 0;
			if (count != 1) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
		}
		return credentials;
	}

	internal static TlsCredentialedSigner Validate13Credentials(TlsCredentials credentials) {
		if (null == credentials) {
			return null;
		}
		if (!(credentials is TlsCredentialedSigner)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return (TlsCredentialedSigner)credentials;
	}

	internal static void NegotiatedCipherSuite(SecurityParameters securityParameters, int cipherSuite) {
		securityParameters.cipherSuite = cipherSuite;
		securityParameters.keyExchangeAlgorithm = GetKeyExchangeAlgorithm(cipherSuite);
		int prfAlgorithm = GetPRFAlgorithm(securityParameters, cipherSuite);
		securityParameters.prfAlgorithm = prfAlgorithm;
		switch (prfAlgorithm) {
		case PrfAlgorithm.ssl_prf_legacy:
		case PrfAlgorithm.tls_prf_legacy:
			{
				securityParameters.prfCryptoHashAlgorithm = -1;
				securityParameters.prfHashLength = -1;
				break;
			}
		default:
			{
				int prfCryptoHashAlgorithm = TlsCryptoUtilities.GetHashForPrf(prfAlgorithm);
				securityParameters.prfCryptoHashAlgorithm = prfCryptoHashAlgorithm;
				securityParameters.prfHashLength = TlsCryptoUtilities.GetHashOutputSize(prfCryptoHashAlgorithm);
				break;
			}
		}
		/*
		 * TODO[tls13] We're slowly moving towards negotiating cipherSuite THEN version. We could
		 * move this to "after parameter negotiation" i.e. after ServerHello/EncryptedExtensions.
		 */
		ProtocolVersion negotiatedVersion = securityParameters.NegotiatedVersion;
		if (IsTlsV13(negotiatedVersion)) {
			securityParameters.verifyDataLength = securityParameters.PrfHashLength;
		}
		else if (negotiatedVersion.IsSsl) {
			securityParameters.verifyDataLength = 36;
		}
		else {
			/*
			 * RFC 9189 4.2.6. The verify_data_length value is equal to 32 for the CTR_OMAC cipher
			 * suites and is equal to 12 for the CNT_IMIT cipher suite.
			 */
			switch (cipherSuite) {
			case CipherSuite.TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC:
			case CipherSuite.TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC:
				{
					securityParameters.verifyDataLength = 32;
					break;
				}
			case CipherSuite.TLS_GOSTR341112_256_WITH_28147_CNT_IMIT:
			default:
				{
					securityParameters.verifyDataLength = 12;
					break;
				}
			}
		}
	}

	internal static void NegotiatedVersion(SecurityParameters securityParameters) {
		if (!IsSignatureAlgorithmsExtensionAllowed(securityParameters.NegotiatedVersion)) {
			securityParameters.clientSigAlgs = null;
			securityParameters.clientSigAlgsCert = null;
			return;
		}
		if (null == Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ClientSigAlgs, (Vector<object>)null)) {
			securityParameters.clientSigAlgs = Org.BouncyCastle.Sharpen.NetCollections.From(GetLegacySupportedSignatureAlgorithms(), (Vector<object>)null);
		}
		if (null == Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ClientSigAlgsCert, (Vector<object>)null)) {
			securityParameters.clientSigAlgsCert = Org.BouncyCastle.Sharpen.NetCollections.From(securityParameters.ClientSigAlgs, (Vector<object>)null);
		}
	}

	internal static void NegotiatedVersionDTLSClient(TlsClientContext clientContext, TlsClient client) {
		SecurityParameters securityParameters = clientContext.GetSecurityParametersHandshake();
		ProtocolVersion negotiatedVersion = securityParameters.NegotiatedVersion;
		if (!ProtocolVersion.IsSupportedDTLSVersionClient(negotiatedVersion)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		NegotiatedVersion(securityParameters);
		client.NotifyServerVersion(negotiatedVersion);
	}

	internal static void NegotiatedVersionDTLSServer(TlsServerContext serverContext) {
		SecurityParameters securityParameters = serverContext.GetSecurityParametersHandshake();
		ProtocolVersion negotiatedVersion = securityParameters.NegotiatedVersion;
		if (!ProtocolVersion.IsSupportedDTLSVersionServer(negotiatedVersion)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		NegotiatedVersion(securityParameters);
	}

	internal static void NegotiatedVersionTLSClient(TlsClientContext clientContext, TlsClient client) {
		SecurityParameters securityParameters = clientContext.GetSecurityParametersHandshake();
		ProtocolVersion negotiatedVersion = securityParameters.NegotiatedVersion;
		if (!ProtocolVersion.IsSupportedTLSVersionClient(negotiatedVersion)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		NegotiatedVersion(securityParameters);
		client.NotifyServerVersion(negotiatedVersion);
	}

	internal static void NegotiatedVersionTLSServer(TlsServerContext serverContext) {
		SecurityParameters securityParameters = serverContext.GetSecurityParametersHandshake();
		ProtocolVersion negotiatedVersion = securityParameters.NegotiatedVersion;
		if (!ProtocolVersion.IsSupportedTLSVersionServer(negotiatedVersion)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		NegotiatedVersion(securityParameters);
	}

	internal static TlsSecret DeriveSecret(SecurityParameters securityParameters, TlsSecret secret, string label, byte[] transcriptHash) {
		int prfCryptoHashAlgorithm = securityParameters.PrfCryptoHashAlgorithm;
		int prfHashLength = securityParameters.PrfHashLength;
		return DeriveSecret(prfCryptoHashAlgorithm, prfHashLength, secret, label, transcriptHash, IsDTLS(securityParameters));
	}

	internal static TlsSecret DeriveSecret(int prfCryptoHashAlgorithm, int prfHashLength, TlsSecret secret, string label, byte[] transcriptHash, bool isDTLS) {
		if (transcriptHash.Length != prfHashLength) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return TlsCryptoUtilities.HkdfExpandLabel(secret, prfCryptoHashAlgorithm, label, transcriptHash, prfHashLength, isDTLS);
	}

	internal static TlsSecret GetSessionMasterSecret(TlsCrypto crypto, TlsSecret masterSecret) {
		if (null != masterSecret) {
			lock (masterSecret) {
				if (masterSecret.IsAlive()) {
					return crypto.AdoptSecret(masterSecret);
				}
			}
		}
		return null;
	}

	internal static bool IsPermittedExtensionType13(int handshakeType, int extensionType) {
		switch (extensionType) {
		case ExtensionType.server_name:
			{
				switch (handshakeType) {
				case HandshakeType.client_hello:
				case HandshakeType.encrypted_extensions:
				case HandshakeType.certificate_request:
					return true;
				default:
					return false;
				}
			}
			goto case ExtensionType.max_fragment_length;
		case ExtensionType.max_fragment_length:
		case ExtensionType.supported_groups:
		case ExtensionType.use_srtp:
		case ExtensionType.heartbeat:
		case ExtensionType.application_layer_protocol_negotiation:
		case ExtensionType.client_certificate_type:
		case ExtensionType.server_certificate_type:
		case ExtensionType.cached_info:
		case ExtensionType.record_size_limit:
			{
				switch (handshakeType) {
				case HandshakeType.client_hello:
				case HandshakeType.encrypted_extensions:
					return true;
				default:
					return false;
				}
			}
			goto case ExtensionType.status_request;
		case ExtensionType.status_request:
		case ExtensionType.signed_certificate_timestamp:
			{
				switch (handshakeType) {
				case HandshakeType.client_hello:
				case HandshakeType.certificate_request:
				case HandshakeType.certificate:
					return true;
				default:
					return false;
				}
			}
			goto case ExtensionType.signature_algorithms;
		case ExtensionType.signature_algorithms:
		case ExtensionType.compress_certificate:
		case ExtensionType.certificate_authorities:
		case ExtensionType.signature_algorithms_cert:
			{
				switch (handshakeType) {
				case HandshakeType.client_hello:
				case HandshakeType.certificate_request:
					return true;
				default:
					return false;
				}
			}
			goto case ExtensionType.padding;
		case ExtensionType.padding:
		case ExtensionType.psk_key_exchange_modes:
		case ExtensionType.post_handshake_auth:
			{
				switch (handshakeType) {
				case HandshakeType.client_hello:
					return true;
				default:
					return false;
				}
			}
			goto case ExtensionType.key_share;
		case ExtensionType.key_share:
		case ExtensionType.supported_versions:
			{
				switch (handshakeType) {
				case HandshakeType.client_hello:
				case HandshakeType.server_hello:
				case HandshakeType.hello_retry_request:
					return true;
				default:
					return false;
				}
			}
			goto case ExtensionType.pre_shared_key;
		case ExtensionType.pre_shared_key:
			// TODO DTLS 1.3 differences
			// case ExtensionType.connection_id:
			{
				switch (handshakeType) {
				case HandshakeType.client_hello:
				case HandshakeType.server_hello:
					return true;
				default:
					return false;
				}
			}
			goto case ExtensionType.early_data;
		case ExtensionType.early_data:
			{
				switch (handshakeType) {
				case HandshakeType.client_hello:
				case HandshakeType.encrypted_extensions:
				case HandshakeType.new_session_ticket:
					return true;
				default:
					return false;
				}
			}
			goto case ExtensionType.cookie;
		case ExtensionType.cookie:
			{
				switch (handshakeType) {
				case HandshakeType.client_hello:
				case HandshakeType.hello_retry_request:
					return true;
				default:
					return false;
				}
			}
			goto case ExtensionType.oid_filters;
		case ExtensionType.oid_filters:
			{
				switch (handshakeType) {
				case HandshakeType.certificate_request:
					return true;
				default:
					return false;
				}
			}
			goto default;
		default:
			{
				return !ExtensionType.IsRecognized(extensionType);
			}
		}
	}

	internal static void CheckExtensionData13(Hashtable<object, object> extensions, int handshakeType, short alertDescription) {
		Enumeration<object> e = extensions.Keys();
		while (e.HasMoreElements()) {
			int? extensionType = (int?)e.NextElement();
			if (null == extensionType || !IsPermittedExtensionType13(handshakeType, extensionType.IntValue())) {
				throw new TlsFatalAlert(alertDescription, "Invalid extension: " + ExtensionType.GetText(extensionType.IntValue()));
			}
		}
	}

	/*
	 * RFC 8446 4.4.2. Extensions in the Certificate message from the server MUST correspond to ones
	 * from the ClientHello message. Extensions in the Certificate message from the client MUST
	 * correspond to extensions in the CertificateRequest message from the server.
	 *
	 * @param certificate       a TLS 1.3 Certificate message received from the peer.
	 * @param requestExtensions the extensions of the ClientHello (for a server Certificate) or the
	 *                          CertificateRequest (for a client Certificate) that this endpoint sent.
	 */
	internal static void Check13CertificateEntryExtensions(Certificate certificate, Hashtable<object, object> requestExtensions) {
		int count = certificate.Length;
		for (int i = 0; i < count; ++i) {
			Hashtable<object, object> extensions = Org.BouncyCastle.Sharpen.NetCollections.From(certificate.GetCertificateEntryAt(i).Extensions, (Hashtable<object, object>)null);
			if (null == extensions) {
				continue;
			}
			Enumeration<object> e = extensions.Keys();
			while (e.HasMoreElements()) {
				int? extensionType = (int?)e.NextElement();
				/*
				 * RFC 8446 4.2. Implementations MUST NOT send extension responses if the remote
				 * endpoint did not send the corresponding extension requests [..]. Upon receiving
				 * such an extension, an endpoint MUST abort the handshake with an
				 * "unsupported_extension" alert.
				 */
				if (!HasExtension(requestExtensions, extensionType)) {
					throw new TlsFatalAlert(AlertDescription.unsupported_extension, "Unrequested extension in CertificateEntry: " + ExtensionType.GetText(extensionType.IntValue()));
				}
			}
		}
	}

	/*
	 * Generate a pre_master_secret and send it encrypted to the server.
	 */
	public static TlsSecret GenerateEncryptedPreMasterSecret(TlsContext context, TlsEncryptor encryptor, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		ProtocolVersion version = context.RsaPreMasterSecretVersion;
		TlsSecret preMasterSecret = context.Crypto.GenerateRsaPreMasterSecret(version);
		byte[] encryptedPreMasterSecret = preMasterSecret.Encrypt(encryptor);
		WriteEncryptedPMS(context, encryptedPreMasterSecret, output_);
		return preMasterSecret;
	}

	internal static void AddPreSharedKeyToClientExtensions(TlsPsk[] psks, Hashtable<object, object> clientExtensions) {
		Vector<object> identities = new Vector<object>(psks.Length);
		for (int i = 0; i < psks.Length; ++i) {
			TlsPsk psk = psks[i];
			// TODO[tls13-psk] Handle obfuscated_ticket_age for resumption PSKs
			identities.Add(new PskIdentity(psk.Identity, 0L));
		}
		TlsExtensionsUtilities.AddPreSharedKeyClientHello(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), new OfferedPsks(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.PskIdentity>(identities)));
	}

	internal static OfferedPsks.BindersConfig AddPreSharedKeyToClientHello(TlsClientContext clientContext, TlsClient client, Hashtable<object, object> clientExtensions, int[] offeredCipherSuites) {
		if (!IsTlsV13(clientContext.ClientVersion)) {
			return null;
		}
		TlsPskExternal[] pskExternals = GetPSKExternalsClient(client, offeredCipherSuites);
		if (null == pskExternals) {
			return null;
		}
		short[] pskKeyExchangeModes = client.GetPskKeyExchangeModes();
		if (IsNullOrEmpty(pskKeyExchangeModes)) {
			throw new TlsFatalAlert(AlertDescription.internal_error, "External PSKs configured but no PskKeyExchangeMode available");
		}
		TlsSecret[] pskEarlySecrets = GetPSKEarlySecrets(clientContext.Crypto, pskExternals);
		int bindersSize = OfferedPsks.GetBindersSize(pskExternals);
		AddPreSharedKeyToClientExtensions(pskExternals, clientExtensions);
		TlsExtensionsUtilities.AddPskKeyExchangeModesExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions), pskKeyExchangeModes);
		return new OfferedPsks.BindersConfig(pskExternals, pskKeyExchangeModes, pskEarlySecrets, bindersSize);
	}

	internal static OfferedPsks.BindersConfig AddPreSharedKeyToClientHelloRetry(TlsClientContext clientContext, OfferedPsks.BindersConfig clientBinders, Hashtable<object, object> clientExtensions) {
		SecurityParameters securityParameters = clientContext.GetSecurityParametersHandshake();
		int prfAlgorithm = GetPRFAlgorithm13(securityParameters.CipherSuite);
		Vector<object> pskIndices = GetPSKIndices(clientBinders.m_psks, prfAlgorithm);
		if (pskIndices.IsEmpty()) {
			return null;
		}
		OfferedPsks.BindersConfig result = clientBinders;
		int count = pskIndices.Size();
		if (count < clientBinders.m_psks.Length) {
			TlsPsk[] psks = new TlsPsk[count];
			TlsSecret[] earlySecrets = new TlsSecret[count];
			for (int i = 0; i < count; ++i) {
				int j = ((int?)pskIndices.ElementAt(i)).IntValue();
				psks[i] = clientBinders.m_psks[j];
				earlySecrets[i] = clientBinders.m_earlySecrets[j];
			}
			int bindersSize = OfferedPsks.GetBindersSize(psks);
			result = new OfferedPsks.BindersConfig(psks, clientBinders.m_pskKeyExchangeModes, earlySecrets, bindersSize);
		}
		AddPreSharedKeyToClientExtensions(result.m_psks, clientExtensions);
		// NOTE: psk_key_exchange_modes should already be in 'clientExtensions' from the ClientHello
		return result;
	}

	internal static OfferedPsks.SelectedConfig SelectPreSharedKey(TlsServerContext serverContext, TlsServer server, Hashtable<object, object> clientHelloExtensions, HandshakeMessageInput clientHelloMessage, TlsHandshakeHash handshakeHash, bool afterHelloRetryRequest) {
		OfferedPsks offeredPsks = TlsExtensionsUtilities.GetPreSharedKeyClientHello(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions));
		if (null != offeredPsks) {
			short[] pskKeyExchangeModes = TlsExtensionsUtilities.GetPskKeyExchangeModesExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientHelloExtensions));
			if (IsNullOrEmpty(pskKeyExchangeModes)) {
				throw new TlsFatalAlert(AlertDescription.missing_extension);
			}
			// TODO[tls13] Fetch these from 'server'
			short[] serverSupportedModes = new short[] { PskKeyExchangeMode.psk_dhe_ke };
			bool useServerOrder = false;
			short selectedMode = SelectPreSharedKeyMode(pskKeyExchangeModes, serverSupportedModes, useServerOrder);
			// TODO[tls13] Add support for psk_ke?
			if (PskKeyExchangeMode.psk_dhe_ke == selectedMode) {
				// TODO[tls13] Prefer to get the exact index from the server?
				TlsPskExternal psk = server.GetExternalPsk(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.PskIdentity>(Org.BouncyCastle.Sharpen.NetCollections.From(offeredPsks.Identities, (Vector<object>)null)));
				if (null != psk) {
					int index = offeredPsks.GetIndexOfIdentity(new PskIdentity(psk.Identity, 0L));
					if (index >= 0) {
						/*
						 * RFC 8446 4.2.11. Prior to accepting PSK key establishment, the server MUST validate the
						 * corresponding binder value [..]. If this value is not present or does not validate, the
						 * server MUST abort the handshake.  Servers SHOULD NOT attempt to validate multiple
						 * binders; rather, they SHOULD select a single PSK and validate solely the binder that
						 * corresponds to that PSK.
						 */
						byte[] binder = (byte[])Org.BouncyCastle.Sharpen.NetCollections.From(offeredPsks.Binders, (Vector<object>)null).ElementAt(index);
						TlsCrypto crypto = serverContext.Crypto;
						TlsSecret earlySecret = GetPSKEarlySecret(crypto, psk);
						// TODO[tls13-psk] Handle resumption PSKs
						bool isExternalPSK = true;
						int pskCryptoHashAlgorithm = TlsCryptoUtilities.GetHashForPrf(psk.PrfAlgorithm);
						byte[] transcriptHash;
						{
							int bindersSize = offeredPsks.BindersSize;
							clientHelloMessage.UpdateHashPrefix(handshakeHash, bindersSize);
							if (afterHelloRetryRequest) {
								transcriptHash = handshakeHash.GetFinalHash(pskCryptoHashAlgorithm);
							}
							else {
								TlsHash hash = crypto.CreateHash(pskCryptoHashAlgorithm);
								handshakeHash.CopyBufferTo(new TlsHashOutputStream(hash));
								transcriptHash = hash.CalculateHash();
							}
							clientHelloMessage.UpdateHashSuffix(handshakeHash, bindersSize);
						}
						byte[] calculatedBinder = CalculatePSKBinder(crypto, isExternalPSK, pskCryptoHashAlgorithm, earlySecret, transcriptHash, serverContext.ServerVersion.IsDtls);
						if (!Arrays.ConstantTimeAreEqual(calculatedBinder, binder)) {
							throw new TlsFatalAlert(AlertDescription.decrypt_error, "Invalid PSK binder");
						}
						return new OfferedPsks.SelectedConfig(index, psk, pskKeyExchangeModes, earlySecret);
					}
				}
			}
		}
		clientHelloMessage.UpdateHash(handshakeHash);
		return null;
	}

	private static short SelectPreSharedKeyMode(short[] clientSupportedModes, short[] serverSupportedModes, bool useServerOrder) {
		if (!IsNullOrEmpty(clientSupportedModes) && !IsNullOrEmpty(serverSupportedModes)) {
			short[] ordered = useServerOrder ? serverSupportedModes : clientSupportedModes;
			short[] unordered = useServerOrder ? clientSupportedModes : serverSupportedModes;
			for (int i = 0; i < ordered.Length; ++i) {
				short candidate = ordered[i];
				if (Arrays.Contains(unordered, candidate) && PskKeyExchangeMode.IsRecognized(candidate)) {
					return candidate;
				}
			}
		}
		return unchecked((short)(-1));
	}

	internal static TlsSecret GetPSKEarlySecret(TlsCrypto crypto, TlsPsk psk) {
		int cryptoHashAlgorithm = TlsCryptoUtilities.GetHashForPrf(psk.PrfAlgorithm);
		return crypto.HkdfInit(cryptoHashAlgorithm).HkdfExtract(cryptoHashAlgorithm, psk.Key);
	}

	internal static TlsSecret[] GetPSKEarlySecrets(TlsCrypto crypto, TlsPsk[] psks) {
		int count = psks.Length;
		TlsSecret[] earlySecrets = new TlsSecret[count];
		for (int i = 0; i < count; ++i) {
			earlySecrets[i] = GetPSKEarlySecret(crypto, psks[i]);
		}
		return earlySecrets;
	}

	internal static TlsPskExternal[] GetPSKExternalsClient(TlsClient client, int[] offeredCipherSuites) {
		Vector<object> externalPSKs = Org.BouncyCastle.Sharpen.NetCollections.From(client.GetExternalPsks(), (Vector<object>)null);
		if (IsNullOrEmpty(externalPSKs)) {
			return null;
		}
		int[] prfAlgorithms = GetPRFAlgorithms13(offeredCipherSuites);
		int count = externalPSKs.Size();
		TlsPskExternal[] result = new TlsPskExternal[count];
		for (int i = 0; i < count; ++i) {
			object element = externalPSKs.ElementAt(i);
			if (!(element is TlsPskExternal)) {
				throw new TlsFatalAlert(AlertDescription.internal_error, "External PSKs element is not a TlsPSKExternal");
			}
			TlsPskExternal pskExternal = (TlsPskExternal)element;
			if (!Arrays.Contains(prfAlgorithms, pskExternal.PrfAlgorithm)) {
				throw new TlsFatalAlert(AlertDescription.internal_error, "External PSK incompatible with offered cipher suites");
			}
			result[i] = pskExternal;
		}
		return result;
	}

	internal static Vector<object> GetPSKIndices(TlsPsk[] psks, int prfAlgorithm) {
		Vector<object> v = new Vector<object>(psks.Length);
		for (int i = 0; i < psks.Length; ++i) {
			if (psks[i].PrfAlgorithm == prfAlgorithm) {
				v.Add(Integers.ValueOf(i));
			}
		}
		return v;
	}

	internal static short ProcessMaxFragmentLengthExtension(Hashtable<object, object> clientExtensions, Hashtable<object, object> serverExtensions, short alertDescription) {
		short maxFragmentLength = TlsExtensionsUtilities.GetMaxFragmentLengthExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverExtensions));
		if (maxFragmentLength >= 0) {
			if (!MaxFragmentLength.IsValid(maxFragmentLength) || (clientExtensions != null && maxFragmentLength != TlsExtensionsUtilities.GetMaxFragmentLengthExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions)))) {
				throw new TlsFatalAlert(alertDescription);
			}
		}
		return maxFragmentLength;
	}

	internal static short ProcessClientCertificateTypeExtension(TlsCrypto tlsCrypto, Hashtable<object, object> clientExtensions, Hashtable<object, object> serverExtensions, short alertDescription) {
		short serverValue = TlsExtensionsUtilities.GetClientCertificateTypeExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverExtensions));
		if (serverValue < 0) {
			return CertificateType.X509;
		}
		if (!tlsCrypto.HasCertificateType(serverValue)) {
			throw new TlsFatalAlert(alertDescription, "Unknown value for client_certificate_type");
		}
		short[] clientValues = TlsExtensionsUtilities.GetClientCertificateTypeExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions));
		if (clientValues == null || !Contains(clientValues, 0, clientValues.Length, serverValue)) {
			throw new TlsFatalAlert(alertDescription, "Invalid selection for client_certificate_type");
		}
		return serverValue;
	}

	internal static short ProcessClientCertificateTypeExtension13(TlsCrypto tlsCrypto, Hashtable<object, object> clientExtensions, Hashtable<object, object> serverExtensions, short alertDescription) {
		short certificateType = ProcessClientCertificateTypeExtension(tlsCrypto, clientExtensions, serverExtensions, alertDescription);
		return ValidateCertificateType13(certificateType, alertDescription);
	}

	internal static short ProcessServerCertificateTypeExtension(TlsCrypto tlsCrypto, Hashtable<object, object> clientExtensions, Hashtable<object, object> serverExtensions, short alertDescription) {
		short serverValue = TlsExtensionsUtilities.GetServerCertificateTypeExtensionServer(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(serverExtensions));
		if (serverValue < 0) {
			return CertificateType.X509;
		}
		if (!tlsCrypto.HasCertificateType(serverValue)) {
			throw new TlsFatalAlert(alertDescription, "Unknown value for server_certificate_type");
		}
		short[] clientValues = TlsExtensionsUtilities.GetServerCertificateTypeExtensionClient(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions));
		if (clientValues == null || !Contains(clientValues, 0, clientValues.Length, serverValue)) {
			throw new TlsFatalAlert(alertDescription, "Invalid selection for server_certificate_type");
		}
		return serverValue;
	}

	internal static short ProcessServerCertificateTypeExtension13(TlsCrypto tlsCrypto, Hashtable<object, object> clientExtensions, Hashtable<object, object> serverExtensions, short alertDescription) {
		short certificateType = ProcessServerCertificateTypeExtension(tlsCrypto, clientExtensions, serverExtensions, alertDescription);
		return ValidateCertificateType13(certificateType, alertDescription);
	}

	private static short ValidateCertificateType13(short certificateType, short alertDescription) {
		if (CertificateType.OpenPGP == certificateType) {
			throw new TlsFatalAlert(alertDescription, "The OpenPGP certificate type MUST NOT be used with TLS 1.3");
		}
		return certificateType;
	}

	internal static int GetMaxHandshakeMessageSize(TlsPeer tlsPeer) {
		return JavaMath.Max(1024, tlsPeer.GetMaxHandshakeMessageSize());
	}
}
