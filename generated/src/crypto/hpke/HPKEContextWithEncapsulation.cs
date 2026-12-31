namespace Org.BouncyCastle.Crypto.Hpke;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// Sender-side <see cref="HpkeContext"/> that additionally carries the <c>enc</c>
/// octet string produced by the KEM's encapsulation step.
/// </summary>
/// <remarks>
/// <para>
/// Returned by <c>HPKE.setupBaseS</c> / <c>SetupPSKS</c> /
/// <c>setupAuthS</c> / <c>setupAuthPSKS</c>. The recipient never produces
/// this subclass — the recipient already has the <c>enc</c> as input to
/// the matching <c>setup*R</c> call.
/// </para><para>
/// <see cref="HpkeContextWithEncapsulation.Encapsulation"/> returns a defensive copy of the encapsulated
/// key for transmission to the recipient (typically prepended to the first
/// ciphertext or carried in a wire-format wrapper such as MLS or OHTTP).</para>
/// </remarks>
public partial class HpkeContextWithEncapsulation : HpkeContext {
	internal readonly byte[] encapsulation;

	public HpkeContextWithEncapsulation(HpkeContext context, byte[] encapsulation) : base(context.aead, context.hkdf, context.exporterSecret, context.suiteId) {
		this.encapsulation = encapsulation;
	}

	public virtual byte[] Encapsulation {
		get {
			return Arrays.Clone(encapsulation);
		}
	}
}
