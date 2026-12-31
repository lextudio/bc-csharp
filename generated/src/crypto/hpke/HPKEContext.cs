namespace Org.BouncyCastle.Crypto.Hpke;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// An HPKE encryption / decryption context produced by one of the
/// <c>HPKE.setup*R</c> (recipient) factory methods, or — via the
/// <see cref="HpkeContextWithEncapsulation"/> subclass — by one of the
/// <c>HPKE.setup*S</c> (sender) factories.
/// </summary>
/// <remarks>
/// <para>
/// The context is stateful: each <see cref="HpkeContext.Seal"/> /
/// <see cref="HpkeContext.Open"/> call advances an internal sequence number that
/// is XOR-mixed into the AEAD nonce per RFC 9180 &amp;sect;5.2, allowing a single
/// context to encrypt or decrypt many messages in order without nonce reuse.
/// <see cref="HpkeContext.Export"/> derives auxiliary key material from the
/// exporter secret and is deterministic — repeated calls with the same
/// <c>(exporterContext, L)</c> return the same bytes.
/// </para><para>
/// Senders should use <see cref="HpkeContextWithEncapsulation.Encapsulation"/>
/// to obtain the <c>enc</c> octet string that must be transmitted alongside
/// the first ciphertext so the receiver can run the matching <c>setup*R</c>.</para>
/// </remarks>
public partial class HpkeContext {
	protected internal readonly Aead aead;

	protected internal readonly Hkdf hkdf;

	protected internal readonly byte[] exporterSecret;

	protected internal readonly byte[] suiteId;

	internal HpkeContext(Aead aead, Hkdf hkdf, byte[] exporterSecret, byte[] suiteId) {
		this.aead = aead;
		this.hkdf = hkdf;
		this.exporterSecret = exporterSecret;
		this.suiteId = suiteId;
	}

	public virtual byte[] Export(byte[] exportContext, int L) {
		return hkdf.LabeledExpand(exporterSecret, suiteId, "sec", exportContext, L);
	}

	public virtual byte[] Seal(byte[] aad, byte[] message) {
		return aead.Seal(aad, message);
	}

	public virtual byte[] Seal(byte[] aad, byte[] pt, int ptOffset, int ptLength) {
		return aead.Seal(aad, pt, ptOffset, ptLength);
	}

	public virtual byte[] Open(byte[] aad, byte[] ct) {
		return aead.Open(aad, ct);
	}

	public virtual byte[] Open(byte[] aad, byte[] ct, int ctOffset, int ctLength) {
		return aead.Open(aad, ct, ctOffset, ctLength);
	}

	public virtual byte[] Extract(byte[] salt, byte[] ikm) {
		return hkdf.Extract(salt, ikm);
	}

	public virtual byte[] Expand(byte[] prk, byte[] info, int L) {
		return hkdf.Expand(prk, info, L);
	}
}
