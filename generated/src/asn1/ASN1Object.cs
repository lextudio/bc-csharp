namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;

/// <summary>Base class for defining an ASN.1 object.</summary>
public abstract partial class Asn1Encodable : IAsn1Convertible, IEncodable {
	public virtual void EncodeTo(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		ToAsn1Object().EncodeTo(output_);
	}

	public virtual void EncodeTo(System.IO.Stream output, string encoding) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		ToAsn1Object().EncodeTo(output_, encoding);
	}

	/// <summary>Return the default BER or DER encoding for this object.</summary>
	/// <returns>BER/DER byte encoded object.</returns>
	/// <remarks>Throws <c>java.io.IOException</c> on encoding error.</remarks>
	public virtual byte[] GetEncoded() {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		ToAsn1Object().EncodeTo(bOut);
		return bOut.ToByteArray();
	}

	/// <summary>Return either the default for "BER" or a DER encoding if "DER" is specified.</summary>
	/// <param name="encoding">name of encoding to use.</param>
	/// <returns>byte encoded object.</returns>
	/// <remarks>Throws <c>IOException</c> on encoding error.</remarks>
	public virtual byte[] GetEncoded(string encoding) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		ToAsn1Object().EncodeTo(bOut, encoding);
		return bOut.ToByteArray();
	}

	public override int GetHashCode() {
		return this.ToAsn1Object().GetHashCode();
	}

	public override bool Equals(object o) {
		if ((object)this == (object)o) {
			return true;
		}
		if (!(o is Asn1Encodable)) {
			return false;
		}
		Asn1Encodable other = (Asn1Encodable)o;
		return this.ToAsn1Object().Equals(other.ToAsn1Object());
	}

	/// <summary>Return true if obj is a byte array and represents an object with the given tag value.</summary>
	/// <param name="obj">object of interest.</param>
	/// <param name="tagValue">tag value to check for.</param>
	/// <returns>true if obj is a byte encoding starting with the given tag value, false otherwise.</returns>
	protected static bool HasEncodedTagValue(object obj, int tagValue) {
		return (obj is byte[]) && (sbyte)((byte[])obj)[0] == tagValue;
	}

	/// <summary>Method providing a primitive representation of this object suitable for encoding.</summary>
	/// <returns>a primitive representation of this object.</returns>
	public abstract Asn1Object ToAsn1Object();
}
