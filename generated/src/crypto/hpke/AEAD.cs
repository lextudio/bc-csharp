namespace Org.BouncyCastle.Crypto.Hpke;

using Org.BouncyCastle.Sharpen;
using AesEngine = Org.BouncyCastle.Crypto.Engines.AesEngine;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using ChaCha20Poly1305 = Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305;
using GcmBlockCipher = Org.BouncyCastle.Crypto.Modes.GcmBlockCipher;
using IAeadCipher = Org.BouncyCastle.Crypto.Modes.IAeadCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/// <summary>
/// AEAD wrapper backing <see cref="HpkeContext.Seal"/>/<see cref="HpkeContext.Open"/>.
/// Holds the key and base nonce derived during context setup and applies the
/// RFC 9180 &amp;sect;5.2 nonce-XOR-counter construction per call. Supports the four
/// AEAD suite IDs registered by RFC 9180 (AES-128-GCM, AES-256-GCM,
/// ChaCha20-Poly1305, and the export-only sentinel 0xFFFF).
/// </summary>
/// <remarks>
/// Typical callers don't construct <c>AEAD</c> directly — obtain a context
/// via <see cref="Hpke.SetupBaseS"/>/etc. and use the seal/open methods on the
/// returned <see cref="HpkeContext"/>.
/// </remarks>
public partial class Aead {
	private readonly short aeadId;

	private readonly byte[] key;

	private readonly byte[] baseNonce;

	private long seq = 0;

	private IAeadCipher cipher;

	public Aead(short aeadId, byte[] key, byte[] baseNonce) {
		this.key = key;
		this.baseNonce = baseNonce;
		this.aeadId = aeadId;
		seq = 0;
		switch (aeadId) {
		case Hpke.aead_AES_GCM128:
		case Hpke.aead_AES_GCM256:
			cipher = GcmBlockCipher.NewInstance(AesEngine.NewInstance());
			break;
		case Hpke.aead_CHACHA20_POLY1305:
			cipher = new ChaCha20Poly1305();
			break;
		case Hpke.aead_EXPORT_ONLY:
			break;
		}
	}

	// used by Sender
	public virtual byte[] Seal(byte[] aad, byte[] pt) {
		return Process(true, aad, pt, 0, pt.Length);
	}

	// used by Sender
	public virtual byte[] Seal(byte[] aad, byte[] pt, int ptOffset, int ptLength) {
		Arrays.ValidateSegment(pt, ptOffset, ptLength);
		return Process(true, aad, pt, ptOffset, ptLength);
	}

	// used by Receiver
	public virtual byte[] Open(byte[] aad, byte[] ct) {
		return Process(false, aad, ct, 0, ct.Length);
	}

	// used by Receiver
	public virtual byte[] Open(byte[] aad, byte[] ct, int ctOffset, int ctLength) {
		Arrays.ValidateSegment(ct, ctOffset, ctLength);
		return Process(false, aad, ct, ctOffset, ctLength);
	}

	private byte[] ComputeNonce() {
		byte[] seq_bytes = Pack.LongToBigEndian(seq);
		byte[] nonce = Arrays.Clone(baseNonce);
		Bytes.XorTo(8, seq_bytes, 0, nonce, nonce.Length - 8);
		return nonce;
	}

	/// <summary>
	/// RFC 9180 sec. 5.2 IncrementSeq. The counter is folded into the nonce as 64 bits, so -1 is
	/// the last usable value; wrapping past it would repeat a nonce under the same key, and the
	/// RFC requires the message limit be reported instead.
	/// </summary>
	private void IncrementSeq() {
		if (seq == -1L) {
			throw new System.InvalidOperationException("HPKE message limit reached");
		}
		seq++;
	}

	private byte[] Process(bool forEncryption, byte[] aad, byte[] buf, int off, int len) {
		ICipherParameters @params;
		switch (aeadId) {
		case Hpke.aead_AES_GCM128:
		case Hpke.aead_AES_GCM256:
		case Hpke.aead_CHACHA20_POLY1305:
			@params = new ParametersWithIV(new KeyParameter(key), ComputeNonce());
			break;
		case Hpke.aead_EXPORT_ONLY:
		default:
			throw new System.InvalidOperationException("Export only mode, cannot be used to seal/open");
		}
		cipher.Init(forEncryption, @params);
		cipher.ProcessAadBytes(aad, 0, aad.Length);
		byte[] output = new byte[cipher.GetOutputSize(len)];
		int pos = cipher.ProcessBytes(buf, off, len, output, 0);
		pos += cipher.DoFinal(output, pos);
		if (pos != output.Length) {
			// Existing AEAD modes should return exact value for getOutputSize.
			throw new System.InvalidOperationException();
		}
		// RFC 9180 sec. 5.2: the sequence number advances only once the operation has succeeded.
		// Advancing it while computing the nonce meant a ciphertext rejected by doFinal still
		// moved the receiver's counter on, so one forged message desynchronised the context from
		// the sender permanently - every subsequent genuine message then failed to open.
		IncrementSeq();
		return output;
	}
}
