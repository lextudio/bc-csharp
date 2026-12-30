namespace Org.BouncyCastle.Crypto.Hpke;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * Sender-side {@link HPKEContext} that additionally carries the {@code enc}
 * octet string produced by the KEM's encapsulation step.
 * <p>
 * Returned by {@code HPKE.setupBaseS} / {@code SetupPSKS} /
 * {@code setupAuthS} / {@code setupAuthPSKS}. The recipient never produces
 * this subclass &mdash; the recipient already has the {@code enc} as input to
 * the matching {@code setup*R} call.
 * <p>
 * {@link #getEncapsulation()} returns a defensive copy of the encapsulated
 * key for transmission to the recipient (typically prepended to the first
 * ciphertext or carried in a wire-format wrapper such as MLS or OHTTP).
 */
public partial class HpkeContextWithEncapsulation : HpkeContext {
	internal readonly byte[] encapsulation;

	public HpkeContextWithEncapsulation(HpkeContext context, byte[] encapsulation) : base(context.aead, context.hkdf, context.exporterSecret, context.suiteId) {
		this.encapsulation = encapsulation;
	}

	public virtual byte[] GetEncapsulation() {
		return Arrays.Clone(encapsulation);
	}
}
