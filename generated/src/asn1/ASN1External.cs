namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using Objects = Org.BouncyCastle.Utilities.Objects;

/// <summary>Class representing the DER-type External</summary>
public abstract partial class Asn1External : Asn1Object {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitConstructed(Asn1Sequence sequence) {
			// TODO Ideally ASN1External would have no subclasses and just hold the sequence
			return sequence.ToASN1External();
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1External), IBerTags.External);

	public static Asn1External GetInstance(object obj) {
		if (obj == null || obj is Asn1External) {
			return (Asn1External)obj;
		}
		else if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1External) {
				return (Asn1External)primitive;
			}
		}
		else if (obj is byte[]) {
			try {
				return (Asn1External)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalArgumentException("failed to construct external from byte[]", e);
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	public static Asn1External GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1External)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1External GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1External)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	internal DerObjectIdentifier directReference;

	internal DerInteger indirectReference;

	// TODO Actually use ASN1ObjectDescriptor for this
	internal Asn1Object dataValueDescriptor;

	internal int encoding;

	internal Asn1Object externalContent;

	internal Asn1External(Asn1Sequence sequence) {
		int offset = 0;
		Asn1Object asn1 = GetObjFromSequence(sequence, offset);
		if (asn1 is DerObjectIdentifier) {
			directReference = (DerObjectIdentifier)asn1;
			asn1 = GetObjFromSequence(sequence, ++offset);
		}
		if (asn1 is DerInteger) {
			indirectReference = (DerInteger)asn1;
			asn1 = GetObjFromSequence(sequence, ++offset);
		}
		if (!(asn1 is Asn1TaggedObject)) {
			dataValueDescriptor = asn1;
			asn1 = GetObjFromSequence(sequence, ++offset);
		}
		if (sequence.Count != offset + 1) {
			throw new System.ArgumentException("input sequence too large");
		}
		if (!(asn1 is Asn1TaggedObject)) {
			throw new System.ArgumentException("No tagged object found in sequence. Structure doesn't seem to be of type External");
		}
		Asn1TaggedObject obj = (Asn1TaggedObject)asn1;
		this.encoding = CheckEncoding(obj.TagNo);
		this.externalContent = GetExternalContent(obj);
	}

	internal Asn1External(DerObjectIdentifier directReference, DerInteger indirectReference, Asn1Object dataValueDescriptor, DerTaggedObject externalData) {
		this.directReference = directReference;
		this.indirectReference = indirectReference;
		this.dataValueDescriptor = dataValueDescriptor;
		this.encoding = CheckEncoding(externalData.TagNo);
		this.externalContent = GetExternalContent(externalData);
	}

	internal Asn1External(DerObjectIdentifier directReference, DerInteger indirectReference, Asn1Object dataValueDescriptor, int encoding, Asn1Object externalData) {
		this.directReference = directReference;
		this.indirectReference = indirectReference;
		this.dataValueDescriptor = dataValueDescriptor;
		this.encoding = CheckEncoding(encoding);
		this.externalContent = CheckExternalContent(encoding, externalData);
	}

	internal abstract Asn1Sequence BuildSequence();

	internal override int EncodedLength(bool withTag) {
		return BuildSequence().EncodedLength(withTag);
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteIdentifier(withTag, IBerTags.Constructed | IBerTags.External);
		BuildSequence().Encode(@out, false);
	}

	internal override Asn1Object ToDERObject() => MakeDer();

	internal Asn1Object MakeDer() {
		return new DerExternal(directReference, indirectReference, dataValueDescriptor, encoding, externalContent);
	}

	internal override Asn1Object ToDLObject() => MakeDL();

	internal Asn1Object MakeDL() {
		return new DLExternal(directReference, indirectReference, dataValueDescriptor, encoding, externalContent);
	}

	public override int GetHashCode() {
		return Objects.HashCode(this.directReference) ^ Objects.HashCode(this.indirectReference) ^ Objects.HashCode(this.dataValueDescriptor) ^ this.encoding ^ this.externalContent.GetHashCode();
	}

	internal override bool EncodeConstructed() {
		return true;
	}

	public override bool Asn1Equals(Asn1Object primitive) {
		if ((object)this == (object)primitive) {
			return true;
		}
		if (!(primitive is Asn1External)) {
			return false;
		}
		Asn1External that = (Asn1External)primitive;
		return Objects.AreEqual(this.directReference, that.directReference) && Objects.AreEqual(this.indirectReference, that.indirectReference) && Objects.AreEqual(this.dataValueDescriptor, that.dataValueDescriptor) && this.encoding == that.encoding && this.externalContent.Equals(that.externalContent);
	}

	/// <summary>Returns the data value descriptor</summary>
	/// <returns>The descriptor</returns>
	public virtual Asn1Object GetDataValueDescriptor() {
		return dataValueDescriptor;
	}

	/// <summary>Returns the direct reference of the external element</summary>
	/// <returns>The reference</returns>
	public virtual DerObjectIdentifier GetDirectReference() {
		return directReference;
	}

	/// <summary>Returns the encoding of the content. Valid values are</summary>
	/// <returns>The encoding</returns>
	/// <remarks>
	/// <list type="bullet">
	/// <item><description><c>0</c> single-ASN1-type</description></item>
	/// <item><description><c>1</c> OCTET STRING</description></item>
	/// <item><description><c>2</c> BIT STRING</description></item>
	/// </list>
	/// </remarks>
	public virtual int GetEncoding() {
		return encoding;
	}

	/// <summary>Returns the content of this element</summary>
	/// <returns>The content</returns>
	public virtual Asn1Object GetExternalContent() {
		return externalContent;
	}

	/// <summary>Returns the indirect reference of this element</summary>
	/// <returns>The reference</returns>
	public virtual DerInteger GetIndirectReference() {
		return indirectReference;
	}

	/// <summary>Checks the encoding of the content. Valid values are</summary>
	/// <param name="encoding">The encoding</param>
	/// <remarks>
	/// <list type="bullet">
	/// <item><description><c>0</c> single-ASN1-type</description></item>
	/// <item><description><c>1</c> OCTET STRING</description></item>
	/// <item><description><c>2</c> BIT STRING</description></item>
	/// </list>
	/// </remarks>
	private static int CheckEncoding(int encoding) {
		if (encoding < 0 || encoding > 2) {
			throw new System.ArgumentException("invalid encoding value: " + encoding);
		}
		return encoding;
	}

	private static Asn1Object CheckExternalContent(int tagNo, Asn1Object externalContent) {
		switch (tagNo) {
		case 1:
			return Asn1OctetString.TYPE.CheckedCast(externalContent);
		case 2:
			return DerBitString.TYPE.CheckedCast(externalContent);
		default:
			return externalContent;
		}
	}

	private static Asn1Object GetExternalContent(Asn1TaggedObject encoding) {
		Asn1Utilities.CheckContextTagClass(encoding);
		switch (encoding.TagNo) {
		case 0:
			return encoding.ExplicitBaseObject.ToAsn1Object();
		case 1:
			return Asn1OctetString.GetInstance(encoding, false);
		case 2:
			return DerBitString.GetInstance(encoding, false);
		default:
			throw new System.ArgumentException("invalid tag: " + Asn1Utilities.GetTagText(encoding));
		}
	}

	private static Asn1Object GetObjFromSequence(Asn1Sequence sequence, int index) {
		if (sequence.Count <= index) {
			throw new System.ArgumentException("too few objects in input sequence");
		}
		return sequence.GetObjectAt(index).ToAsn1Object();
	}
}
