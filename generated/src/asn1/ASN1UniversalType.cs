namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Objects = Org.BouncyCastle.Utilities.Objects;

public abstract partial class Asn1UniversalType : Asn1Type {
	internal readonly Asn1Tag m_tag;

	internal Asn1UniversalType(System.Type javaClass, int tagNumber) : base(javaClass) {
		this.m_tag = Asn1Tag.Create(IBerTags.UNIVERSAL, tagNumber);
	}

	internal Asn1Object CheckedCast(Asn1Object primitive) {
		if (javaClass.IsInstance(primitive)) {
			return primitive;
		}
		throw new System.ArgumentException("unexpected object: " + Objects.GetClassName(primitive));
	}

	internal Asn1Object FromExplicit(Asn1Object primitive) {
		if (javaClass.IsInstance(primitive)) {
			return primitive;
		}
		throw new System.InvalidOperationException("unexpected explicit encoding");
	}

	internal virtual Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
		throw new System.InvalidOperationException("unexpected implicit primitive encoding");
	}

	internal virtual Asn1Object FromImplicitConstructed(Asn1Sequence sequence) {
		throw new System.InvalidOperationException("unexpected implicit constructed encoding");
	}

	internal Asn1Object FromByteArray(byte[] bytes) {
		return CheckedCast(Asn1Object.FromByteArray(bytes));
	}

	internal Asn1Object GetContextTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return CheckedCast(Asn1Utilities.CheckContextTagClass(taggedObject).GetBaseUniversal(declaredExplicit, this));
	}

	internal Asn1Object GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return CheckedCast(taggedObject.GetBaseUniversal(declaredExplicit, this));
	}

	internal Asn1Tag Tag {
		get {
			return m_tag;
		}
	}
}
