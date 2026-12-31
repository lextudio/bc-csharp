namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;

/// <summary>class for processing an FieldElement as a DER object.</summary>
public partial class X9FieldElement : Asn1Encodable {
	protected ECFieldElement f;

	public X9FieldElement(ECFieldElement f) {
		this.f = f;
	}

	public virtual ECFieldElement Value {
		get {
			return f;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	///  FieldElement ::= OCTET STRING
	/// </code>
	/// <para>
	/// </para><list type="number">
	/// <item><description> if q is an odd prime then the field element is
	/// processed as an Integer and converted to an octet string
	/// according to x 9.62 4.3.1.</description></item>
	/// <item><description> if q is 2m then the bit string
	/// contained in the field element is converted into an octet
	/// string with the same ordering padded at the front if necessary.
	/// </description></item>
	/// </list>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		int byteCount = X9IntegerConverter.GetByteLength(f);
		byte[] paddedBigInteger = X9IntegerConverter.IntegerToBytes(f.ToBigInteger(), byteCount);
		return new DerOctetString(paddedBigInteger);
	}
}
