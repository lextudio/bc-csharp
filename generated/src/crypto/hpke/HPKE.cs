namespace Org.BouncyCastle.Crypto.Hpke;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>
/// Hybrid Public Key Encryption (HPKE) per
/// <see href="https://www.rfc-editor.org/rfc/rfc9180.html">RFC 9180</see>.
/// </summary>
/// <remarks>
/// <para>
/// Top-level facade. A single instance pins a (mode, KEM, KDF, AEAD) suite via
/// the constructor and exposes:
/// </para><list type="bullet">
///   <item><description><c>setupBaseS</c> / <c>setupBaseR</c> / <c>SetupPSKS</c> /
///       <c>setupPSKR</c> / <c>setupAuthS</c> / <c>setupAuthR</c> /
///       <c>setupAuthPSKS</c> / <c>setupAuthPSKR</c> — return a stateful
///       <see cref="HpkeContext"/> (recipient) or <see cref="HpkeContextWithEncapsulation"/>
///       (sender, also carries the <c>enc</c> octet string).</description></item>
///   <item><description><see cref="Hpke.Seal">seal(pkR, info, aad, pt)</see> / <see cref="Hpke.Open">open(enc, skR, info, aad, ct)</see> —
///       single-message conveniences that do setup + seal/open in one call.</description></item>
///   <item><description><see cref="Hpke.SendExport">sendExport</see> / <see cref="Hpke.ReceiveExport">receiveExport</see> —
///       export-only operation (no AEAD seal); pair with the
///       <see cref="Hpke.aead_EXPORT_ONLY"/> sentinel suite when seal/open aren't needed.</description></item>
///   <item><description><see cref="Hpke.SerializePublicKey"/> / <see cref="Hpke.DeserializePublicKey"/> /
///       <see cref="Hpke.SerializePrivateKey"/> — KEM-aware key encoding helpers.</description></item>
/// </list>
/// The package package overview covers the
/// typical sender/receiver caller flow and the supported algorithm matrix.
/// </remarks>
public partial class Hpke {
	// modes
	public const byte mode_base = 0x00;

	public const byte mode_psk = 0x01;

	public const byte mode_auth = 0x02;

	public const byte mode_auth_psk = 0x03;

	// kems
	public const short kem_P256_SHA256 = 16;

	/// <remarks>Deprecated. use kem_P384_SHA384</remarks>
	public const short kem_P384_SHA348 = 17;

	public const short kem_P384_SHA384 = 17;

	public const short kem_P521_SHA512 = 18;

	public const short kem_X25519_SHA256 = 32;

	public const short kem_X448_SHA512 = 33;

	// draft-ietf-hpke-pq (ML-KEM, and the PQ/T hybrids of draft-irtf-cfrg-concrete-hybrid-kems)
	public const short kem_ML_KEM_512 = 0x0040;

	public const short kem_ML_KEM_768 = 0x0041;

	public const short kem_ML_KEM_1024 = 0x0042;

	public const short kem_MLKEM768_P256 = 0x0050;

	public const short kem_MLKEM1024_P384 = 0x0051;

	// draft-connolly-cfrg-xwing-kem; MLKEM768-X25519 in draft-ietf-hpke-pq
	public const short kem_X_WING = 0x647a;

	public const short kem_MLKEM768_X25519 = kem_X_WING;

	// kdfs
	public const short kdf_HKDF_SHA256 = 0x0001;

	public const short kdf_HKDF_SHA384 = 0x0002;

	public const short kdf_HKDF_SHA512 = 0x0003;

	// aeads
	public const short aead_AES_GCM128 = 0x0001;

	public const short aead_AES_GCM256 = 0x0002;

	public const short aead_CHACHA20_POLY1305 = 0x0003;

	public const short aead_EXPORT_ONLY = unchecked((short)(0xFFFF));

	private readonly byte[] default_psk = null;

	private readonly byte[] default_psk_id = null;

	private readonly byte mode;

	private readonly short kemId;

	private readonly short kdfId;

	private readonly short aeadId;

	private readonly Kem kem;

	private readonly Hkdf hkdf;

	private readonly int encSize;

	internal short Nk;

	/// <summary>Hybrid Public Key Encryption as described in RFC9180.</summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9180.html"/>
	public Hpke(byte mode, short kemId, short kdfId, short aeadId) {
		this.mode = mode;
		this.kemId = kemId;
		this.kdfId = kdfId;
		this.aeadId = aeadId;
		this.hkdf = new Hkdf(kdfId);
		this.kem = CreateKEM(kemId);
		if (aeadId == aead_AES_GCM128) {
			Nk = 16;
		}
		else {
			Nk = 32;
		}
		this.encSize = kem.GetEncryptionSize();
	}

	public Hpke(byte mode, short kemId, short kdfId, short aeadId, Kem kem, int encSize) {
		this.mode = mode;
		this.kemId = kemId;
		this.kdfId = kdfId;
		this.aeadId = aeadId;
		this.hkdf = new Hkdf(kdfId);
		this.kem = kem;
		if (aeadId == aead_AES_GCM128) {
			Nk = 16;
		}
		else {
			Nk = 32;
		}
		this.encSize = encSize;
	}

	private static Kem CreateKEM(short kemId) {
		switch (kemId) {
		case kem_ML_KEM_512:
		case kem_ML_KEM_768:
		case kem_ML_KEM_1024:
			return new MLKem(kemId);
		case kem_X_WING:
			return new XWingKem();
		case kem_MLKEM768_P256:
		case kem_MLKEM1024_P384:
			return new MlkemecHybridKem(kemId);
		default:
			return new Dhkem(kemId);
		}
	}

	public virtual int EncSize {
		get {
			return encSize;
		}
	}

	public virtual byte Mode {
		get {
			return mode;
		}
	}

	public virtual short KemId {
		get {
			return kemId;
		}
	}

	public virtual short KdfId {
		get {
			return kdfId;
		}
	}

	public virtual short AeadId {
		get {
			return aeadId;
		}
	}

	private void VerifyPSKInputs(byte mode, byte[] psk, byte[] pskid) {
		bool got_psk = (!Arrays.AreEqual(psk, default_psk));
		bool got_psk_id = (!Arrays.AreEqual(pskid, default_psk_id));
		if (got_psk != got_psk_id) {
			throw new System.ArgumentException("Inconsistent PSK inputs");
		}
		if (got_psk && ((sbyte)mode % 2 == 0)) {
			throw new System.ArgumentException("PSK input provided when not needed");
		}
		if ((!got_psk) && ((sbyte)mode % 2 == 1)) {
			throw new System.ArgumentException("Missing required PSK input");
		}
	}

	private HpkeContext KeySchedule(byte mode, byte[] sharedSecret, byte[] info, byte[] psk, byte[] pskid) {
		VerifyPSKInputs(mode, psk, pskid);
		byte[] suiteId = Arrays.Concatenate(Strings.ToByteArray("HPKE"), Pack.ShortToBigEndian(kemId), Pack.ShortToBigEndian(kdfId), Pack.ShortToBigEndian(aeadId));
		byte[] pskidHash = hkdf.LabeledExtract(null, suiteId, "psk_id_hash", pskid);
		byte[] infoHash = hkdf.LabeledExtract(null, suiteId, "info_hash", info);
		byte[] modeArray = new byte[1];
		modeArray[0] = mode;
		byte[] keyScheduleContext = Arrays.Concatenate(modeArray, pskidHash, infoHash);
		byte[] secret = hkdf.LabeledExtract(sharedSecret, suiteId, "secret", psk);
		byte[] key = hkdf.LabeledExpand(secret, suiteId, "key", keyScheduleContext, Nk);
		byte[] base_nonce = hkdf.LabeledExpand(secret, suiteId, "base_nonce", keyScheduleContext, 12);
		//Nn
		byte[] exporter_secret = hkdf.LabeledExpand(secret, suiteId, "exp", keyScheduleContext, hkdf.GetHashSize());
		//todo Nk*2 with replace hash digest size
		return new HpkeContext(new Aead(aeadId, key, base_nonce), hkdf, exporter_secret, suiteId);
	}

	public virtual AsymmetricCipherKeyPair GeneratePrivateKey() {
		return kem.GeneratePrivateKey();
	}

	public virtual byte[] SerializePublicKey(AsymmetricKeyParameter pk) {
		return kem.SerializePublicKey(pk);
	}

	public virtual byte[] SerializePrivateKey(AsymmetricKeyParameter sk) {
		return kem.SerializePrivateKey(sk);
	}

	public virtual AsymmetricKeyParameter DeserializePublicKey(byte[] pkEncoded) {
		return kem.DeserializePublicKey(pkEncoded);
	}

	public virtual AsymmetricCipherKeyPair DeserializePrivateKey(byte[] skEncoded, byte[] pkEncoded) {
		return kem.DeserializePrivateKey(skEncoded, pkEncoded);
	}

	public virtual AsymmetricCipherKeyPair DeriveKeyPair(byte[] ikm) {
		return kem.DeriveKeyPair(ikm);
	}

	public virtual byte[][] SendExport(AsymmetricKeyParameter pkR, byte[] info, byte[] exporterContext, int L, byte[] psk, byte[] pskId, AsymmetricCipherKeyPair skS) {
		HpkeContextWithEncapsulation ctx;
		byte[][] output = new byte[2][];
		// ct and enc
		switch (mode) {
		case mode_base:
			ctx = SetupBaseS(pkR, info);
			break;
		case mode_auth:
			ctx = SetupAuthS(pkR, info, skS);
			break;
		case mode_psk:
			ctx = SetupPSKS(pkR, info, psk, pskId);
			break;
		case mode_auth_psk:
			ctx = SetupAuthPSKS(pkR, info, psk, pskId, skS);
			break;
		default:
			throw new System.InvalidOperationException("Unknown mode");
		}
		output[0] = ctx.encapsulation;
		output[1] = ctx.Export(exporterContext, L);
		return output;
	}

	public virtual byte[] ReceiveExport(byte[] enc, AsymmetricCipherKeyPair skR, byte[] info, byte[] exporterContext, int L, byte[] psk, byte[] pskId, AsymmetricKeyParameter pkS) {
		HpkeContext ctx;
		switch (mode) {
		case mode_base:
			ctx = SetupBaseR(enc, skR, info);
			break;
		case mode_auth:
			ctx = SetupAuthR(enc, skR, info, pkS);
			break;
		case mode_psk:
			ctx = SetupPSKR(enc, skR, info, psk, pskId);
			break;
		case mode_auth_psk:
			ctx = SetupAuthPSKR(enc, skR, info, psk, pskId, pkS);
			break;
		default:
			throw new System.InvalidOperationException("Unknown mode");
		}
		return ctx.Export(exporterContext, L);
	}

	public virtual byte[][] Seal(AsymmetricKeyParameter pkR, byte[] info, byte[] aad, byte[] pt, byte[] psk, byte[] pskId, AsymmetricCipherKeyPair skS) {
		HpkeContextWithEncapsulation ctx;
		byte[][] output = new byte[2][];
		// ct and enc
		switch (mode) {
		case mode_base:
			ctx = SetupBaseS(pkR, info);
			break;
		case mode_auth:
			ctx = SetupAuthS(pkR, info, skS);
			break;
		case mode_psk:
			ctx = SetupPSKS(pkR, info, psk, pskId);
			break;
		case mode_auth_psk:
			ctx = SetupAuthPSKS(pkR, info, psk, pskId, skS);
			break;
		default:
			throw new System.InvalidOperationException("Unknown mode");
		}
		output[0] = ctx.Seal(aad, pt);
		output[1] = ctx.Encapsulation;
		return output;
	}

	public virtual byte[] Open(byte[] enc, AsymmetricCipherKeyPair skR, byte[] info, byte[] aad, byte[] ct, byte[] psk, byte[] pskId, AsymmetricKeyParameter pkS) {
		HpkeContext ctx;
		switch (mode) {
		case mode_base:
			ctx = SetupBaseR(enc, skR, info);
			break;
		case mode_auth:
			ctx = SetupAuthR(enc, skR, info, pkS);
			break;
		case mode_psk:
			ctx = SetupPSKR(enc, skR, info, psk, pskId);
			break;
		case mode_auth_psk:
			ctx = SetupAuthPSKR(enc, skR, info, psk, pskId, pkS);
			break;
		default:
			throw new System.InvalidOperationException("Unknown mode");
		}
		return ctx.Open(aad, ct);
	}

	public virtual HpkeContextWithEncapsulation SetupBaseS(AsymmetricKeyParameter pkR, byte[] info) {
		byte[][] output = kem.Encap(pkR);
		// sharedSecret, enc
		HpkeContext ctx = KeySchedule(mode_base, output[0], info, default_psk, default_psk_id);
		return new HpkeContextWithEncapsulation(ctx, output[1]);
	}

	// Variant of setupBaseS() where caller can provide their own ephemeral key pair.
	// This should only be used to validate test vectors.
	public virtual HpkeContextWithEncapsulation SetupBaseS(AsymmetricKeyParameter pkR, byte[] info, AsymmetricCipherKeyPair kpE) {
		byte[][] output = kem.Encap(pkR, kpE);
		// sharedSecret, enc
		HpkeContext ctx = KeySchedule(mode_base, output[0], info, default_psk, default_psk_id);
		return new HpkeContextWithEncapsulation(ctx, output[1]);
	}

	// Variant of setupBaseS() where caller supplies the KEM's encapsulation randomness
	// (the "ier" value of ML-KEM HPKE test vectors, or the "eseed" of X-Wing ones).
	// This should only be used to validate test vectors.
	public virtual HpkeContextWithEncapsulation SetupBaseS(AsymmetricKeyParameter pkR, byte[] info, byte[] ier) {
		byte[][] output = kem.Encap(pkR, ier);
		// sharedSecret, enc
		HpkeContext ctx = KeySchedule(mode_base, output[0], info, default_psk, default_psk_id);
		return new HpkeContextWithEncapsulation(ctx, output[1]);
	}

	public virtual HpkeContext SetupBaseR(byte[] enc, AsymmetricCipherKeyPair skR, byte[] info) {
		byte[] sharedSecret = kem.Decap(enc, skR);
		return KeySchedule(mode_base, sharedSecret, info, default_psk, default_psk_id);
	}

	public virtual HpkeContextWithEncapsulation SetupPSKS(AsymmetricKeyParameter pkR, byte[] info, byte[] psk, byte[] psk_id) {
		byte[][] output = kem.Encap(pkR);
		// sharedSecret, enc
		HpkeContext ctx = KeySchedule(mode_psk, output[0], info, psk, psk_id);
		return new HpkeContextWithEncapsulation(ctx, output[1]);
	}

	public virtual HpkeContext SetupPSKR(byte[] enc, AsymmetricCipherKeyPair skR, byte[] info, byte[] psk, byte[] psk_id) {
		byte[] sharedSecret = kem.Decap(enc, skR);
		return KeySchedule(mode_psk, sharedSecret, info, psk, psk_id);
	}

	public virtual HpkeContextWithEncapsulation SetupAuthS(AsymmetricKeyParameter pkR, byte[] info, AsymmetricCipherKeyPair skS) {
		byte[][] output = kem.AuthEncap(pkR, skS);
		HpkeContext ctx = KeySchedule(mode_auth, output[0], info, default_psk, default_psk_id);
		return new HpkeContextWithEncapsulation(ctx, output[1]);
	}

	public virtual HpkeContext SetupAuthR(byte[] enc, AsymmetricCipherKeyPair skR, byte[] info, AsymmetricKeyParameter pkS) {
		byte[] sharedSecret = kem.AuthDecap(enc, skR, pkS);
		return KeySchedule(mode_auth, sharedSecret, info, default_psk, default_psk_id);
	}

	public virtual HpkeContextWithEncapsulation SetupAuthPSKS(AsymmetricKeyParameter pkR, byte[] info, byte[] psk, byte[] psk_id, AsymmetricCipherKeyPair skS) {
		byte[][] output = kem.AuthEncap(pkR, skS);
		HpkeContext ctx = KeySchedule(mode_auth_psk, output[0], info, psk, psk_id);
		return new HpkeContextWithEncapsulation(ctx, output[1]);
	}

	public virtual HpkeContext SetupAuthPSKR(byte[] enc, AsymmetricCipherKeyPair skR, byte[] info, byte[] psk, byte[] psk_id, AsymmetricKeyParameter pkS) {
		byte[] sharedSecret = kem.AuthDecap(enc, skR, pkS);
		return KeySchedule(mode_auth_psk, sharedSecret, info, psk, psk_id);
	}
}
