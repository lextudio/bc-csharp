namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;

/// <summary>
/// Base class for ASN.1 primitive objects. These are the actual objects used to generate byte encodings.
/// </summary>
public abstract partial class Asn1Object : Asn1Encodable {
	internal Asn1Object() {
	}

	public override void EncodeTo(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		Asn1OutputStream asn1Out = Asn1OutputStream.Create(output_);
		asn1Out.WritePrimitive(this, true);
		asn1Out.FlushInternal();
	}

	public override void EncodeTo(System.IO.Stream output, string encoding) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		Asn1OutputStream asn1Out = Asn1OutputStream.Create(output_, encoding);
		asn1Out.WritePrimitive(this, true);
		asn1Out.FlushInternal();
	}

	/// <summary>
	/// Parse an ASN.1 (BER) encoding from a byte array. Checks there are no extra bytes following the encoding.
	/// </summary>
	/// <param name="data">the byte array to parse.</param>
	/// <returns>the base ASN.1 object parsed from the byte array.</returns>
	/// <remarks>
	/// Throws <c>IOException</c> if there is a problem parsing the data, or parsing did not exhaust the available data.
	/// </remarks>
	public static Asn1Object FromByteArray(byte[] data) {
		Asn1InputStream aIn = new Asn1InputStream(data);
		try {
			Asn1Object o = aIn.ReadObject();
			if (aIn.Available() != 0) {
				throw new System.IO.IOException("extra data found after object");
			}
			return o;
		}
		catch (System.InvalidCastException e) {
			throw Exceptions.IoException("cannot recognise object in stream", e);
		}
	}

	/// <summary>
	/// Parse the first ASN.1 (BER) encoding from an <c>InputStream</c>.The stream is not closed by this method and may
	/// contain further data beyond the first ASN.1 encoding.
	/// </summary>
	/// <param name="input">the stream to parse.</param>
	/// <returns>the base ASN.1 object parsed from the stream.</returns>
	/// <remarks>Throws <c>IOException</c> if there is a problem parsing the data.</remarks>
	public static Asn1Object FromStream(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		Asn1InputStream aIn = new Asn1InputStream(input_);
		try {
			// NOTE: Leave open
			return aIn.ReadObject();
		}
		catch (System.InvalidCastException e) {
			throw Exceptions.IoException("cannot recognise object in stream", e);
		}
	}

	public sealed override bool Equals(object o) {
		if ((object)this == (object)o) {
			return true;
		}
		return (o is Asn1Encodable) && Asn1Equals(((Asn1Encodable)o).ToAsn1Object());
	}

	public bool Equals(Asn1Encodable other) {
		return (object)this == (object)other || (null != other && Asn1Equals(other.ToAsn1Object()));
	}

	public bool Equals(Asn1Object other) {
		return this == other || Asn1Equals(other);
	}

	public sealed override Asn1Object ToAsn1Object() {
		return this;
	}

	/// <summary>Return the current object as one which encodes using Distinguished Encoding Rules.</summary>
	/// <returns>a DER version of this.</returns>
	internal virtual Asn1Object ToDERObject() {
		return this;
	}

	/// <summary>Return the current object as one which encodes using Definite Length encoding.</summary>
	/// <returns>a DL version of this.</returns>
	internal virtual Asn1Object ToDLObject() {
		return this;
	}

	public abstract override int GetHashCode();

	/// <summary>Return true if this objected is a CONSTRUCTED one, false otherwise.</summary>
	/// <returns>true if CONSTRUCTED bit set on object's tag, false otherwise.</returns>
	internal abstract bool EncodeConstructed();

	internal abstract int EncodedLength(bool withTag);

	internal abstract void Encode(Asn1OutputStream @out, bool withTag);

	/// <summary>Equality (similarity) comparison for two ASN1Primitive objects.</summary>
	public abstract bool Asn1Equals(Asn1Object o);
}
