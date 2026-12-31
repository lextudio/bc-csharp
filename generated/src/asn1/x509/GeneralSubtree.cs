namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

/// <summary>
/// Class for containing a restriction object subtrees in NameConstraints. See
/// RFC 3280.
/// </summary>
/// <seealso cref="NameConstraints"/>
/// <remarks>
/// <code>
///       GeneralSubtree ::= SEQUENCE
///       {
///         base                    GeneralName,
///         minimum         [0]     BaseDistance DEFAULT 0,
///         maximum         [1]     BaseDistance OPTIONAL
///       }
/// </code>
/// </remarks>
public partial class GeneralSubtree : Asn1Encodable {
	private static readonly BigInteger ZERO = BigInteger.ValueOf(0);

	private GeneralName @base;

	private DerInteger minimum;

	private DerInteger maximum;

	private GeneralSubtree(Asn1Sequence seq) {
		// base (GeneralName) is mandatory; an empty sequence is malformed.
		if (seq.Count < 1) {
			throw new System.ArgumentException("Bad sequence size: 0");
		}
		@base = GeneralName.GetInstance(seq.GetObjectAt(0));
		switch (seq.Count) {
		case 1:
			break;
		case 2:
			Asn1TaggedObject o = Asn1TaggedObject.GetInstance(seq.GetObjectAt(1));
			switch (o.TagNo) {
			case 0:
				minimum = DerInteger.GetInstance(o, false);
				break;
			case 1:
				maximum = DerInteger.GetInstance(o, false);
				break;
			default:
				throw new System.ArgumentException("Bad tag number: " + o.TagNo);
			}
			break;
		case 3:
			{
				{
					Asn1TaggedObject oMin = Asn1TaggedObject.GetInstance(seq.GetObjectAt(1));
					if (oMin.TagNo != 0) {
						throw new System.ArgumentException("Bad tag number for 'minimum': " + oMin.TagNo);
					}
					minimum = DerInteger.GetInstance(oMin, false);
				}
				{
					Asn1TaggedObject oMax = Asn1TaggedObject.GetInstance(seq.GetObjectAt(2));
					if (oMax.TagNo != 1) {
						throw new System.ArgumentException("Bad tag number for 'maximum': " + oMax.TagNo);
					}
					maximum = DerInteger.GetInstance(oMax, false);
				}
				break;
			}
		default:
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
	}

	/// <summary>
	/// Constructor from a given details.
	///
	/// According RFC 3280, the minimum and maximum fields are not used with any
	/// name forms, thus minimum MUST be zero, and maximum MUST be absent.
	/// </summary>
	/// <param name="base">A restriction.</param>
	/// <param name="minimum">Minimum</param>
	/// <param name="maximum">Maximum</param>
	/// <remarks>
	/// If minimum is <c>null</c>, zero is assumed, if
	/// maximum is <c>null</c>, maximum is absent.
	/// </remarks>
	public GeneralSubtree(GeneralName @base, BigInteger minimum, BigInteger maximum) {
		this.@base = @base;
		if (maximum != null) {
			this.maximum = new DerInteger(maximum);
		}
		if (minimum == null) {
			this.minimum = null;
		}
		else {
			this.minimum = new DerInteger(minimum);
		}
	}

	public GeneralSubtree(GeneralName @base) : this(@base, null, null) {
	}

	public static GeneralSubtree GetInstance(Asn1TaggedObject o, bool @explicit) {
		return new GeneralSubtree(Asn1Sequence.GetInstance(o, @explicit));
	}

	public static GeneralSubtree GetInstance(object obj) {
		if (obj == null) {
			return null;
		}
		if (obj is GeneralSubtree) {
			return (GeneralSubtree)obj;
		}
		return new GeneralSubtree(Asn1Sequence.GetInstance(obj));
	}

	public virtual GeneralName Base {
		get {
			return @base;
		}
	}

	public virtual BigInteger Minimum {
		get {
			if (minimum == null) {
				return ZERO;
			}
			return minimum.Value;
		}
	}

	public virtual BigInteger Maximum {
		get {
			if (maximum == null) {
				return null;
			}
			return maximum.Value;
		}
	}

	/// <summary>
	/// Produce an object suitable for an ASN1OutputStream.
	///
	/// Returns:
	/// </summary>
	/// <returns>a ASN1Primitive</returns>
	/// <remarks>
	/// <code>
	///       GeneralSubtree ::= SEQUENCE
	///       {
	///         base                    GeneralName,
	///         minimum         [0]     BaseDistance DEFAULT 0,
	///         maximum         [1]     BaseDistance OPTIONAL
	///       }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(@base);
		if (minimum != null && !minimum.HasValue(0)) {
			v.Add(new DerTaggedObject(false, 0, minimum));
		}
		if (maximum != null) {
			v.Add(new DerTaggedObject(false, 1, maximum));
		}
		return new DerSequence(v);
	}
}
