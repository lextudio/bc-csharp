namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;

/// <summary>Options controlling the conversion of an X.509 certificate to C509.</summary>
public partial class C509ConversionOptions {
	/// <summary>
	/// The default options: elliptic curve points are compressed and the ECDSA
	/// signature component width is derived from the signature itself.
	/// </summary>
	public static readonly C509ConversionOptions Default = new C509ConversionOptions(true, 0);

	private readonly bool pointCompression;

	private readonly int ecdsaSignatureValueWidth;

	private C509ConversionOptions(bool pointCompression, int ecdsaSignatureValueWidth) {
		this.pointCompression = pointCompression;
		this.ecdsaSignatureValueWidth = ecdsaSignatureValueWidth;
	}

	/// <summary>
	/// Return a copy of these options with point compression turned on or off. When on
	/// (the default), an uncompressed id-ecPublicKey subjectPublicKey is stored in
	/// compressed form - for a re-encoded certificate using the 0xfe/0xfd markers of
	/// Section 3.2.1 so the original DER can be recovered.
	/// </summary>
	public virtual C509ConversionOptions WithPointCompression(bool pointCompression) {
		return new C509ConversionOptions(pointCompression, ecdsaSignatureValueWidth);
	}

	/// <summary>
	/// Return a copy of these options with a fixed octet width for the components of an
	/// ECDSA style signature value (Section 3.2.2 - for example 32 for P-256). The
	/// default of 0 derives the width from the signature's own component lengths,
	/// rounded up to the width of the nearest common curve.
	/// </summary>
	public virtual C509ConversionOptions WithEcdsaSignatureValueWidth(int width) {
		return new C509ConversionOptions(pointCompression, width);
	}

	internal virtual bool IsPointCompression() {
		return pointCompression;
	}

	internal virtual int GetEcdsaSignatureValueWidth() {
		return ecdsaSignatureValueWidth;
	}
}
