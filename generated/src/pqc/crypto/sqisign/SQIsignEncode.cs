namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>
/// The byte encodings of keys and signatures: port of <c>src/verification/ref/lvlx/encode_public.c</c> and
/// <c>src/signature/ref/lvlx/encode_secret.c</c> (Chapter 6 of the specification).
/// </summary>
/// <remarks>
/// <para>
/// A public key is A(E_pk) || hint_pk, a signature A(E_aux) || m00 || m01 || m10 || m11 || chl || hint_aux ||
/// hint_chall, a secret key the public key || N || x || y || m00 || m01 || m10 || m11 with (x, y, N) the secret ideal
/// and m its matrix. Elements of GF(p^2) are re then im, each FP_ENCODED_BYTES bytes little endian; the matrix entries
/// (RESPONSE_BYTES each in a signature, CHALLENGE_BYTES in a secret key), the challenge (CHALLENGE_BYTES) and the
/// ideal (FP_ENCODED_BYTES each) are unsigned little-endian integers, the hints one byte each.
/// </para>
/// <para>
/// A half of a GF(p^2) element must be below p, as the specification has it: the decoders return false for a value
/// of p or more.
/// </para>
/// </remarks>
internal sealed partial class SQIsignEncode {
	private readonly SQIsignEngine engine;

	private readonly Fp2Field gf;

	internal SQIsignEncode(SQIsignEngine engine) {
		this.engine = engine;
		this.gf = engine.gf;
	}

	/// <summary><c>encode_digits</c>: the low nbytes bytes of x, little endian.</summary>
	internal static void EncodeDigits(byte[] enc, int off, BigInteger x, int nbytes) {
		for (int i = 0; i < nbytes; i++) {
			enc[off + i] = (byte)x.ShiftRight(8 * i).IntValue();
		}
	}

	/// <summary>
	/// <c>decode_digits</c>: nbytes little-endian bytes as a non-negative integer. The bytes can be those of a private
	/// key, so the big-endian copy made of them is cleared before this returns.
	/// </summary>
	internal static BigInteger DecodeDigits(byte[] enc, int off, int nbytes) {
		byte[] be = new byte[nbytes];
		for (int i = 0; i < nbytes; i++) {
			be[nbytes - 1 - i] = enc[off + i];
		}
		BigInteger x = new BigInteger(1, be);
		Arrays.Fill(be, unchecked((byte)(0)));
		return x;
	}

	/// <summary><c>proj_to_bytes</c>: x / z, which z must be non-zero for; returns the offset after it.</summary>
	private int ProjToBytes(byte[] enc, int off, Fp2 x, Fp2 z) {
		Fp2 tmp = new Fp2();
		gf.Fp2Copy(tmp, z);
		gf.Fp2Inv(tmp);
		gf.Fp2Mul(tmp, x, tmp);
		gf.Fp2Encode(enc, off, tmp);
		return off + engine.fp2EncodedBytes;
	}

	/// <summary>
	/// <c>ec_curve_from_bytes</c>: curve = (A : 1) with A24 = (0 : 0), not computed (C clears the whole curve first).
	/// Returns false if a half of A is not below p.
	/// </summary>
	private bool CurveFromBytes(EcCurve curve, byte[] enc, int off) {
		gf.Fp2SetZero(curve.A24.x);
		gf.Fp2SetZero(curve.A24.z);
		curve.isA24ComputedAndNormalized = false;
		int canonical = gf.Fp2Decode(curve.A, enc, off);
		gf.Fp2SetOne(curve.C);
		return canonical != 0;
	}

	/// <summary><c>public_key_to_bytes</c>: PUBLICKEY_BYTES bytes at off.</summary>
	internal void PublicKeyToBytes(byte[] enc, int off, SQIsignPublicKeyData pk) {
		off = ProjToBytes(enc, off, pk.curve.A, pk.curve.C);
		enc[off] = (byte)pk.hintPk;
	}

	/// <summary>
	/// <c>public_key_from_bytes</c>: PUBLICKEY_BYTES bytes at off. Returns false if A is not canonical.
	/// </summary>
	internal bool PublicKeyFromBytes(SQIsignPublicKeyData pk, byte[] enc, int off) {
		bool canonical = CurveFromBytes(pk.curve, enc, off);
		pk.hintPk = enc[off + engine.fp2EncodedBytes] & 0xFF;
		return canonical;
	}

	/// <summary>
	/// <c>secret_key_to_bytes</c>: SECRETKEY_BYTES bytes at off, pk's encoding first. The integers are non-negative,
	/// as C requires; each is written as its low bytes, so a matrix entry of 2^lambda is written as 0.
	/// </summary>
	internal void SecretKeyToBytes(byte[] enc, int off, SQIsignSecretKeyData sk, SQIsignPublicKeyData pk) {
		PublicKeyToBytes(enc, off, pk);
		off += engine.publicKeyBytes;
		EncodeDigits(enc, off, sk.secretIdeal.norm.v, engine.fpEncodedBytes);
		off += engine.fpEncodedBytes;
		EncodeDigits(enc, off, sk.secretIdeal.x.v, engine.fpEncodedBytes);
		off += engine.fpEncodedBytes;
		EncodeDigits(enc, off, sk.secretIdeal.y.v, engine.fpEncodedBytes);
		off += engine.fpEncodedBytes;
		for (int i = 0; i < 2; i++) {
			for (int j = 0; j < 2; j++) {
				EncodeDigits(enc, off, sk.matBAcanToBA0Two[i][j].v, engine.challengeBytes);
				off += engine.challengeBytes;
			}
		}
	}

	/// <summary>
	/// <c>secret_key_from_bytes</c>: SECRETKEY_BYTES bytes at off into sk and pk (sk's curve is pk's). Each integer
	/// gets the bound C's decoding gives it, 64 times its number of 64-bit words plus 1. Returns false if A of the
	/// public key is not canonical.
	/// </summary>
	internal bool SecretKeyFromBytes(SQIsignSecretKeyData sk, SQIsignPublicKeyData pk, byte[] enc, int off) {
		bool canonical = PublicKeyFromBytes(pk, enc, off);
		off += engine.publicKeyBytes;
		off = IbzFromBytes(sk.secretIdeal.norm, enc, off, engine.fpEncodedBytes);
		off = IbzFromBytes(sk.secretIdeal.x, enc, off, engine.fpEncodedBytes);
		off = IbzFromBytes(sk.secretIdeal.y, enc, off, engine.fpEncodedBytes);
		for (int i = 0; i < 2; i++) {
			for (int j = 0; j < 2; j++) {
				off = IbzFromBytes(sk.matBAcanToBA0Two[i][j], enc, off, engine.challengeBytes);
			}
		}
		EcCurve.Copy(sk.curve, pk.curve);
		return canonical;
	}

	/// <summary>
	/// <c>sig_ibz_from_bytes</c>: x = nbytes unsigned little-endian bytes at off; returns the offset after them.
	/// </summary>
	private int IbzFromBytes(Ibz x, byte[] enc, int off, int nbytes) {
		int ndigits = (nbytes + 7) / 8;
		engine.mp.CopyBits(x, DecodeDigits(enc, off, nbytes), 64 * ndigits);
		return off + nbytes;
	}

	/// <summary><c>signature_to_bytes</c>: SIGNATURE_BYTES bytes at off.</summary>
	internal void SignatureToBytes(byte[] enc, int off, SQIsignSignature sig) {
		gf.Fp2Encode(enc, off, sig.eAuxA);
		off += engine.fp2EncodedBytes;
		for (int i = 0; i < 2; i++) {
			for (int j = 0; j < 2; j++) {
				EncodeDigits(enc, off, sig.matBchallCanToBChall[i][j], engine.responseBytes);
				off += engine.responseBytes;
			}
		}
		EncodeDigits(enc, off, sig.challCoeff, engine.challengeBytes);
		off += engine.challengeBytes;
		enc[off++] = (byte)sig.hintAux;
		enc[off] = (byte)sig.hintChall;
	}

	/// <summary>
	/// <c>signature_from_bytes</c>: SIGNATURE_BYTES bytes at off. Returns false if A(E_aux) is not canonical.
	/// </summary>
	internal bool SignatureFromBytes(SQIsignSignature sig, byte[] enc, int off) {
		bool canonical = gf.Fp2Decode(sig.eAuxA, enc, off) != 0;
		off += engine.fp2EncodedBytes;
		for (int i = 0; i < 2; i++) {
			for (int j = 0; j < 2; j++) {
				sig.matBchallCanToBChall[i][j] = DecodeDigits(enc, off, engine.responseBytes);
				off += engine.responseBytes;
			}
		}
		sig.challCoeff = DecodeDigits(enc, off, engine.challengeBytes);
		off += engine.challengeBytes;
		sig.hintAux = enc[off++] & 0xFF;
		sig.hintChall = enc[off] & 0xFF;
		return canonical;
	}
}
