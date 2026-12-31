namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Fp12 = Org.BouncyCastle.Math.EC.Sm9.Fp12;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using PaddedBufferedBlockCipher = Org.BouncyCastle.Crypto.Paddings.PaddedBufferedBlockCipher;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using Pkcs7Padding = Org.BouncyCastle.Crypto.Paddings.Pkcs7Padding;
using SM3Digest = Org.BouncyCastle.Crypto.Digests.SM3Digest;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sm9Curve = Org.BouncyCastle.Math.EC.Sm9.Sm9Curve;
using Sm9EncMasterPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Sm9EncMasterPrivateKeyParameters;
using Sm9EncMasterPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Sm9EncMasterPublicKeyParameters;
using Sm9EncPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Sm9EncPrivateKeyParameters;
using Sm9EncPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Sm9EncPublicKeyParameters;
using Sm9Pairing = Org.BouncyCastle.Math.EC.Sm9.Sm9Pairing;
using Sm9Sm3 = Org.BouncyCastle.Crypto.Generators.Sm9Sm3;
using Sm9kemExtractor = Org.BouncyCastle.Crypto.Kems.Sm9kemExtractor;

/// <summary>
/// The SM9 public key encryption algorithm (GM/T 0044.4-2016, clause 7). Two
/// data-encapsulation methods are supported: a KDF-based stream cipher
/// (<see cref="Sm9Engine.Mode.Stream"/>) and SM4 in ECB mode with PKCS#7 padding
/// (<see cref="Sm9Engine.Mode.Sm4"/>). The ciphertext is C = C1 || C3 || C2, where C1 is the
/// G1 point [r]Q_B encoded as x||y, C3 = MAC(K2, C2), and C2 is the encapsulated
/// message.
/// </summary>
/// <remarks>
/// <para>
/// Usage follows the <see cref="SM2Engine"/> pattern: construct with the desired mode,
/// <c>init(true, new ParametersWithRandom(recipientKey, random))</c> to encrypt or
/// <c>init(false, userKey)</c> to decrypt, then <see cref="Sm9Engine.ProcessBlock"/>.
/// </para><para>
/// The mode is the caller's to keep: C1 || C3 || C2 does not record which method produced it, so a
/// ciphertext has to be decrypted by an engine constructed for the mode it was encrypted in. Neither
/// mode produces or accepts a 16-byte C2: the stream mode refuses a 16-byte message, the SM4 mode a
/// message of fewer than 16 bytes, which pads to one block, and both refuse a 16-byte C2 on
/// decryption. A message of fewer than 16 bytes has to be sent in stream mode, and one of exactly
/// 16 bytes in SM4 mode.
/// </para><para>
/// Usage warning: an identity's encryption key should be used for this algorithm
/// or for the KEM (<see cref="Sm9kemExtractor"/>), but not for
/// both. A deployment needing both has its KGC publish a separate hid for each function,
/// as it already does for the key exchange, so that the two keys are distinct. <see cref="Sm9Engine.Init"/> also
/// refuses for decryption a key declared for the KEM, and one that has been used
/// for it - see <see cref="Sm9EncPrivateKeyParameters.RecordUsage"/>.</para>
/// </remarks>
public partial class Sm9Engine {
	/// <summary>
	/// The GM/T 0044.4-2016 data-encapsulation method. (A constants class rather than
	/// an enum so the single source also compiles for the legacy pre-Java-5
	/// distributions.)
	/// </summary>
	public sealed partial class Mode {
		/// <summary>KDF-based stream cipher (XOR) encapsulation (method a).</summary>
		public static readonly Sm9Engine.Mode Stream = new Sm9Engine.Mode();

		/// <summary>SM4/ECB/PKCS#7 block cipher encapsulation (method b), with no IV.</summary>
		/// <remarks>
		/// <para>
		/// The three texts of the standard do not agree on what this method puts on the wire, and
		/// the choice here is the one the Chinese edition's own worked example makes. GM/T 0044.4-2016
		/// (Chinese) says only C2 = Enc(K1, M), naming no mode, IV or padding, and its companion
		/// example, GM/T 0044.5-2016 Annex D.1, is SM4-ECB with PKCS#5 padding and no IV. The
		/// official English translation adds a zero IV that is not transmitted and PKCS#7 padding,
		/// and its Annex D.1 example is SM4-CBC. GB/T 38635.2-2020 9.2 places a 16-byte IV at the
		/// front of C2 and allows any GB/T 17964 mode, and its example is CBC with a zero IV.
		/// </para><para>
		/// A peer built from the English edition or from GB/T 38635.2 therefore does not
		/// interoperate with this mode. Agree the edition out of band.</para>
		/// </remarks>
		public static readonly Sm9Engine.Mode Sm4 = new Sm9Engine.Mode();

		internal Mode() {
		}
	}

	private const int K2_LEN = 32;

	// K2_len = 256 bits
	/// <summary>
	/// Draws of r allowed for one encryption. A draw is discarded when it falls outside [1, N-1],
	/// which a draw of N's bit length does with probability under 0.29, or when the derived K1 comes
	/// out all zero, the standard's own retry, with probability 2^-(8 * K1_len). Needing this many
	/// draws in a row has a probability below 2^-220, so reaching it means the random source is not
	/// producing usable values rather than that the draws were unlucky.
	/// </summary>
	private const int MAX_REDRAWS = 128;

	/// <summary>
	/// Largest K1 length the KDF can be asked for. In stream mode K1 is as long as the message, so
	/// the KDF length (K1_len + K2_len) * 8 is driven by a caller- or wire-supplied size; past this
	/// it overflows int and <see cref="Sm9Sm3.Kdf"/> sizes its output buffer from a negative length,
	/// raising NegativeArraySizeException rather than the InvalidCipherTextException this engine
	/// declares. The SM4 mode is unaffected - its K1 is a fixed 16 bytes.
	/// </summary>
	private const int MAX_K1_LEN = (Integer.MAX_VALUE / 8) - K2_LEN;

	/// <summary>
	/// K1_len for the SM4 method: the SM4 key, 128 bits. It is also the one C2 length neither mode
	/// produces or accepts: the stream mode refuses a 16-byte message and the SM4 mode a message of
	/// fewer than 16 bytes, which pads to one block, and both refuse a 16-byte C2 on decryption. The
	/// restriction covers both modes in both directions, and SM9EngineTest holds the engine to it.
	/// </summary>
	private const int SM4_K1_LEN = 16;

	private readonly Sm9Engine.Mode mode;

	private bool forEncryption;

	private Sm9EncPublicKeyParameters recipient;

	private Sm9EncPrivateKeyParameters userKey;

	private SecureRandom random;

	/// <summary>Base constructor: SM4 data encapsulation (<see cref="Sm9Engine.Mode.Sm4"/>).</summary>
	public Sm9Engine() : this(Sm9Engine.Mode.Sm4) {
	}

	public Sm9Engine(Sm9Engine.Mode mode) {
		if (mode == null) {
			throw new System.ArgumentException("mode cannot be null");
		}
		this.mode = mode;
	}

	/// <summary>
	/// Initialise the engine. For encryption pass the recipient's
	/// <see cref="Sm9EncPublicKeyParameters"/>, optionally wrapped in a
	/// <see cref="ParametersWithRandom"/>; for decryption pass the user's
	/// <see cref="Sm9EncPrivateKeyParameters"/>. A recipient key formed under
	/// <see cref="Sm9EncMasterPrivateKeyParameters.HidExchange"/>, or a key-exchange user key, is
	/// refused: both belong to the key exchange, not to encryption.
	/// </summary>
	public virtual void Init(bool forEncryption, ICipherParameters param) {
		// the previous key is dropped before the new parameters are examined, so that an init this
		// goes on to refuse leaves the engine uninitialised - processBlock then says so - rather than
		// still holding the last key for processBlock to run under
		this.recipient = null;
		this.userKey = null;
		this.random = null;
		this.forEncryption = forEncryption;
		if (forEncryption) {
			SecureRandom provided = null;
			ICipherParameters key = param;
			if (param is ParametersWithRandom) {
				ParametersWithRandom rParam = (ParametersWithRandom)param;
				provided = rParam.Random;
				key = rParam.Parameters;
			}
			if (!(key is Sm9EncPublicKeyParameters)) {
				throw new System.ArgumentException("SM9 encryption requires an SM9EncPublicKeyParameters recipient key");
			}
			Sm9EncPublicKeyParameters recipientKey = (Sm9EncPublicKeyParameters)key;
			if (recipientKey.GetHid() == Sm9EncMasterPrivateKeyParameters.HidExchange) {
				// the decryption side's refusal of a key-exchange key, made where the sender can see
				// it: no decryption key can be derived under the exchange's hid, so a ciphertext to
				// a recipient key formed under it could never be opened, and the mistake only
				// showed once the recipient tried
				throw new System.ArgumentException("SM9 encryption requires an encryption recipient key, not a key-exchange key under HID_EXCHANGE (0x02)");
			}
			// the source is obtained before the recipient is installed, as the recipient is what
			// marks the engine initialised, and obtaining the default source can fail
			this.random = CryptoServicesRegistrar.GetSecureRandom(provided);
			this.recipient = recipientKey;
		}
		else {
			if (!(param is Sm9EncPrivateKeyParameters)) {
				throw new System.ArgumentException("SM9 decryption requires an SM9EncPrivateKeyParameters user key");
			}
			Sm9EncPrivateKeyParameters userKey = (Sm9EncPrivateKeyParameters)param;
			if (userKey.IsExchangeKey) {
				// keep the exchange and decryption usages on separate keys - a shared
				// key would give any exchange peer a pairing oracle on de
				throw new System.ArgumentException("SM9 decryption requires an encryption user key, not a key-exchange key");
			}
			// a key is held to the first of the KEM and decryption it is used for
			userKey.RecordUsage(Sm9EncPrivateKeyParameters.UsageDecryption);
			this.userKey = userKey;
			this.recipient = null;
			this.random = null;
		}
	}

	/// <summary>
	/// Return an upper bound for the output produced by <see cref="Sm9Engine.ProcessBlock"/> on
	/// <c>inputLen</c> input bytes (exact for encryption and stream-mode decryption,
	/// an upper bound for SM4-mode decryption, whose padding length is unknown until
	/// removed).
	/// </summary>
	public virtual int GetOutputSize(int inputLen) {
		if (recipient == null && userKey == null) {
			// which direction the size is for depends on init, and forEncryption defaults to false,
			// so before it this silently answered as for decryption
			throw new System.InvalidOperationException("SM9 engine not initialised");
		}
		if (inputLen < 0) {
			throw new System.ArgumentException("inputLen cannot be negative");
		}
		if (forEncryption) {
			// in long arithmetic: the SM4 rounding and the 96-byte C1 || C3 overflow int near
			// Integer.MAX_VALUE, where the int form went negative
			long size = 96L + ((mode == Sm9Engine.Mode.Sm4) ? ((((long)inputLen >> 4) + 1) << 4) : inputLen);
			if (size > Integer.MAX_VALUE) {
				throw new System.ArgumentException("SM9 output for " + inputLen + " bytes does not fit an array");
			}
			return (int)size;
		}
		return JavaMath.Max(0, inputLen - 96);
	}

	public virtual byte[] ProcessBlock(byte[] @in, int inOff, int inLen) {
		if (inOff < 0 || inLen < 0 || inOff > @in.Length - inLen) {
			// the range is checked before it is copied, as SM2Engine checks it, rather than left to
			// surface as an ArrayIndexOutOfBoundsException from the copy
			throw new DataLengthException("input buffer too short");
		}
		byte[] data = new byte[inLen];
		JavaSystem.Arraycopy(@in, inOff, data, 0, inLen);
		if (forEncryption) {
			if (recipient == null) {
				throw new System.InvalidOperationException("SM9 engine not initialised for encryption");
			}
			try {
				return Encrypt(data);
			}
			finally {
				// the copy is of the plaintext: Cipher.SM9 hands the message over in a buffer it
				// erases itself, and this copy is erased as well
				Arrays.Clear(data);
			}
		}
		if (userKey == null) {
			throw new System.InvalidOperationException("SM9 engine not initialised for decryption");
		}
		return Decrypt(data);
	}

	private byte[] Encrypt(byte[] message) {
		if (mode == Sm9Engine.Mode.Stream && message.Length == 0) {
			// K1_len is the message length, so an empty message has no K1 to test
			// against zero and the retry loop would never terminate; the SM4 mode
			// refuses it too, as it does every message of fewer than 16 bytes - see below.
			throw new InvalidCipherTextException("SM9 stream mode cannot encrypt an empty message");
		}
		Sm9EncMasterPublicKeyParameters master = recipient.GetMasterPublicKey();
		byte[] identity = recipient.GetIdentity();
		Fp12 g = master.PairingWithP2();
		BigInteger n = Sm9Curve.N;
		int k1Len = (mode == Sm9Engine.Mode.Sm4) ? SM4_K1_LEN : message.Length;
		if (k1Len > MAX_K1_LEN) {
			throw new InvalidCipherTextException("SM9 message too long for the stream mode KDF");
		}
		if (mode == Sm9Engine.Mode.Stream && k1Len == SM4_K1_LEN) {
			// neither mode produces a 16-byte C2 - see SM4_K1_LEN
			throw new InvalidCipherTextException("SM9 stream mode cannot encrypt a 16-byte message");
		}
		if (mode == Sm9Engine.Mode.Sm4 && message.Length < SM4_K1_LEN) {
			// fewer than 16 bytes pad to a single SM4 block, a 16-byte C2 - see SM4_K1_LEN
			throw new InvalidCipherTextException("SM9 SM4 mode cannot encrypt a message shorter than 16 bytes");
		}
		if (mode == Sm9Engine.Mode.Sm4 && 96L + ((((long)message.Length >> 4) + 1) << 4) > Integer.MAX_VALUE) {
			// MAX_K1_LEN bounds the stream mode, whose K1 is as long as the message; the SM4 mode's
			// bound is the ciphertext's array, the test getOutputSize makes, where the padding's
			// length had overflowed int in the block cipher's output size
			throw new InvalidCipherTextException("SM9 message too long for an SM4-mode ciphertext to fit an array");
		}
		for (int attempt = 0; ; ++attempt) {
			if (attempt == MAX_REDRAWS) {
				// GM/T 0044.4 7.1.1 A6 redraws r on an all-zero K1 and does not bound the redraws,
				// because each is independent with probability 2^-(8 * K1_len). A source that yields
				// nothing usable - only zeros, say - would make the loop spin rather than fail, so it
				// is bounded: reaching this many draws is not a chance event.
				throw new InvalidCipherTextException("SM9 encryption could not draw a usable ephemeral");
			}
			// A1: r in [1, N-1], drawn and range-checked here rather than by
			// BigIntegers.createRandomInRange, which after a thousand draws out of range falls back
			// to one that cannot fail - for a source that yields only zeros, r = 1
			BigInteger r = BigIntegers.CreateRandomBigInteger(n.BitLength(), random);
			if (r.Signum() == 0 || r.CompareTo(n) >= 0) {
				continue;
			}
			// C1 = [r]Q_B, formed without forming Q_B - see multiplyRecipientPoint
			ECPoint c1;
			try {
				c1 = master.MultiplyRecipientPoint(identity, recipient.GetHid(), r);
			}
			catch (System.ArgumentException e) {
				// Q_B at infinity: an identity the KGC could derive no user key for, so there is no
				// recipient to encrypt to. processBlock declares InvalidCipherTextException, and this
				// used to escape it as a NullPointerException from the pairing instead.
				throw new InvalidCipherTextException(e.Message);
			}
			Fp12 w = g.PowSecureFixedBase(r);
			byte[] c1b = Sm9Curve.G1ToBytes(c1);
			byte[] k = Kdf(c1b, w, identity, (k1Len + K2_LEN) * 8);
			byte[] k1 = Arrays.CopyOfRange(k, 0, k1Len);
			byte[] k2 = Arrays.CopyOfRange(k, k1Len, k1Len + K2_LEN);
			try {
				if (Arrays.AreAllZeroes(k1, 0, k1Len)) {
					continue;
				}
				byte[] c2 = (mode == Sm9Engine.Mode.Sm4) ? Sm4(true, k1, message) : Xor(message, k1);
				byte[] c3 = Mac(k2, c2);
				return Arrays.Concatenate(c1b, c3, c2);
			}
			finally {
				// K1 is the SM4 key or the keystream and K2 the MAC key; none of them is needed
				// once the ciphertext is formed, or once the draw is discarded for an all-zero K1
				Arrays.Clear(k);
				Arrays.Clear(k1);
				Arrays.Clear(k2);
			}
		}
	}

	private byte[] Decrypt(byte[] ciphertext) {
		if (ciphertext.Length < 64 + 32) {
			throw new InvalidCipherTextException("SM9 ciphertext too short");
		}
		if (mode == Sm9Engine.Mode.Stream && ciphertext.Length == 64 + 32) {
			throw new InvalidCipherTextException("SM9 stream-mode ciphertext has an empty C2");
		}
		if (mode == Sm9Engine.Mode.Sm4 && (ciphertext.Length == 64 + 32 || (ciphertext.Length - (64 + 32)) % 16 != 0)) {
			// SM4/ECB/PKCS#7 output is never empty and always whole blocks. Anything else would reach the
			// block cipher once the MAC checked - which the sender, knowing K2, can arrange - and fail there
			// with an unchecked DataLengthException; checked here it also costs no pairing.
			throw new InvalidCipherTextException("SM9 SM4-mode ciphertext has a C2 length that is not a positive multiple of 16");
		}
		ECPoint c1;
		try {
			c1 = Sm9Curve.G1FromBytes(ciphertext, 0);
		}
		catch (System.ArgumentException e) {
			// a coordinate at or above q is not a field element
			throw new InvalidCipherTextException("invalid SM9 ciphertext point C1", e);
		}
		if (c1.IsInfinity || !c1.IsValid) {
			throw new InvalidCipherTextException("invalid SM9 ciphertext point C1");
		}
		byte[] c1b = Sm9Curve.G1ToBytes(c1);
		byte[] c3 = Arrays.CopyOfRange(ciphertext, 64, 96);
		byte[] c2 = Arrays.CopyOfRange(ciphertext, 96, ciphertext.Length);
		int k1Len = (mode == Sm9Engine.Mode.Sm4) ? SM4_K1_LEN : c2.Length;
		if (k1Len > MAX_K1_LEN) {
			// checked before the pairing so an over-long ciphertext is rejected without paying for one
			throw new InvalidCipherTextException("SM9 ciphertext too long for the stream mode KDF");
		}
		if (mode == Sm9Engine.Mode.Stream && k1Len == SM4_K1_LEN) {
			// neither mode accepts a 16-byte C2 - see SM4_K1_LEN; refused before the pairing
			throw new InvalidCipherTextException("SM9 stream-mode ciphertext has a 16-byte C2");
		}
		if (mode == Sm9Engine.Mode.Sm4 && c2.Length == SM4_K1_LEN) {
			// likewise in this mode, which no longer produces one - see SM4_K1_LEN
			throw new InvalidCipherTextException("SM9 SM4-mode ciphertext has a 16-byte C2");
		}
		Fp12 w = Sm9Pairing.Pairing(c1, userKey.PrivatePoint);
		byte[] k = Kdf(c1b, w, userKey.Identity, (k1Len + K2_LEN) * 8);
		byte[] k1 = Arrays.CopyOfRange(k, 0, k1Len);
		byte[] k2 = Arrays.CopyOfRange(k, k1Len, k1Len + K2_LEN);
		try {
			// B3's all-zero K1 and B5's MAC mismatch are both checked before either is acted on, and
			// a ciphertext either one refuses is refused in the same way: the refusal does not say
			// which check it failed
			bool k1Zero = Arrays.AreAllZeroes(k1, 0, k1Len);
			byte[] c3check = Mac(k2, c2);
			bool macFailed = !Arrays.ConstantTimeAreEqual(c3, c3check);
			// the MAC of C2 under K2 is erased once compared, as K2 is: for a C2 the caller chose it
			// is the C3 that would make that ciphertext pass the check
			Arrays.Clear(c3check);
			if (k1Zero | macFailed) {
				throw new InvalidCipherTextException("SM9 MAC check failed");
			}
			return (mode == Sm9Engine.Mode.Sm4) ? Sm4(false, k1, c2) : Xor(c2, k1);
		}
		finally {
			// however the decryption ends, the derived keys are not needed past it - and on the
			// rejection paths especially, K1 is the key to a ciphertext this call has refused
			Arrays.Clear(k);
			Arrays.Clear(k1);
			Arrays.Clear(k2);
		}
	}

	/// <summary>
	/// Run the KDF for one encryption or decryption. w is the secret K is derived from, so the array
	/// it is serialised into and the KDF input built from it are erased once the KDF has read them,
	/// as K, K1 and K2 are erased once they have been used.
	/// </summary>
	private static byte[] Kdf(byte[] c1b, Fp12 w, byte[] identity, int klenBits) {
		byte[] wb = Sm9Pairing.ToBytes(w);
		byte[] z = Arrays.Concatenate(c1b, wb, identity);
		try {
			return Sm9Sm3.Kdf(z, klenBits);
		}
		finally {
			Arrays.Clear(z);
			Arrays.Clear(wb);
		}
	}

	private static byte[] Xor(byte[] @in, byte[] pad) {
		byte[] @out = new byte[@in.Length];
		for (int i = 0; i < @in.Length; ++i) {
			@out[i] = (byte)((sbyte)@in[i] ^ (sbyte)pad[i]);
		}
		return @out;
	}

	private static byte[] Sm4(bool forEncryption, byte[] key, byte[] @in) {
		KeyParameter keyParam = new KeyParameter(key);
		byte[] @out = null;
		byte[] result = null;
		try {
			PaddedBufferedBlockCipher cipher = new PaddedBufferedBlockCipher(new SM4Engine(), new Pkcs7Padding());
			cipher.Init(forEncryption, keyParam);
			@out = new byte[cipher.GetOutputSize(@in.Length)];
			int len = cipher.ProcessBytes(@in, 0, @in.Length, @out, 0);
			len += cipher.DoFinal(@out, len);
			result = (len == @out.Length) ? @out : Arrays.CopyOfRange(@out, 0, len);
			return result;
		}
		finally {
			// KeyParameter holds its own copy of K1, which erasing K1 does not reach. out is returned
			// as it is when nothing was stripped; otherwise - on decryption, or if the operation
			// failed - it is a working buffer holding the plaintext with its padding, and is erased
			Arrays.Clear(keyParam.Key);
			if (@out != result) {
				Arrays.Clear(@out);
			}
		}
	}

	// MAC(K2, Z) = H_v(Z || K2) = SM3(Z || K2) (GM/T 0044.4) - note the key is hashed after the data.
	private static byte[] Mac(byte[] k2, byte[] z) {
		SM3Digest sm3 = new SM3Digest();
		sm3.BlockUpdate(z, 0, z.Length);
		sm3.BlockUpdate(k2, 0, k2.Length);
		byte[] @out = new byte[32];
		sm3.DoFinal(@out, 0);
		return @out;
	}
}
