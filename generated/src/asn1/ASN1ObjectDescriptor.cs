namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;

public sealed partial class Asn1ObjectDescriptor : Asn1Object {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString) {
			return new Asn1ObjectDescriptor((Asn1GraphicString)Asn1GraphicString.TYPE.FromImplicitPrimitive(octetString));
		}

		internal override Asn1Object FromImplicitConstructed(Asn1Sequence sequence) {
			return new Asn1ObjectDescriptor((Asn1GraphicString)Asn1GraphicString.TYPE.FromImplicitConstructed(sequence));
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1ObjectDescriptor), IBerTags.ObjectDescriptor);

	/// <summary>Return an ObjectDescriptor from the passed in object.</summary>
	/// <param name="obj">an ASN1ObjectDescriptor or an object that can be converted into one.</param>
	/// <returns>an ASN1ObjectDescriptor instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static Asn1ObjectDescriptor GetInstance(object obj) {
		if (obj == null || obj is Asn1ObjectDescriptor) {
			return (Asn1ObjectDescriptor)obj;
		}
		else if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1ObjectDescriptor) {
				return (Asn1ObjectDescriptor)primitive;
			}
		}
		else if (obj is byte[]) {
			try {
				return (Asn1ObjectDescriptor)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalArgumentException("failed to construct object descriptor from byte[]", e);
			}
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Return an ObjectDescriptor from a tagged object.</summary>
	/// <param name="taggedObject">the tagged object holding the object we want.</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly tagged,
	///                     false otherwise.
	/// </param>
	/// <returns>an ASN1ObjectDescriptor instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the tagged object cannot be converted.</remarks>
	public static Asn1ObjectDescriptor GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1ObjectDescriptor)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1ObjectDescriptor GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1ObjectDescriptor)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	private readonly Asn1GraphicString baseGraphicString;

	public Asn1ObjectDescriptor(Asn1GraphicString baseGraphicString) {
		if (null == baseGraphicString) {
			throw new System.ArgumentNullException(null, "'baseGraphicString' cannot be null");
		}
		this.baseGraphicString = baseGraphicString;
	}

	public Asn1GraphicString BaseGraphicString {
		get {
			return baseGraphicString;
		}
	}

	internal override bool EncodeConstructed() {
		return false;
	}

	internal override int EncodedLength(bool withTag) {
		return baseGraphicString.EncodedLength(withTag);
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteIdentifier(withTag, IBerTags.ObjectDescriptor);
		baseGraphicString.Encode(@out, false);
	}

	internal override Asn1Object ToDERObject() {
		Asn1GraphicString der = (Asn1GraphicString)baseGraphicString.ToDERObject();
		return der == baseGraphicString ? this : new Asn1ObjectDescriptor(der);
	}

	internal override Asn1Object ToDLObject() {
		Asn1GraphicString dl = (Asn1GraphicString)baseGraphicString.ToDLObject();
		return dl == baseGraphicString ? this : new Asn1ObjectDescriptor(dl);
	}

	public override bool Asn1Equals(Asn1Object other) {
		if (!(other is Asn1ObjectDescriptor)) {
			return false;
		}
		Asn1ObjectDescriptor that = (Asn1ObjectDescriptor)other;
		return this.baseGraphicString.Asn1Equals(that.baseGraphicString);
	}

	public override int GetHashCode() {
		return ~baseGraphicString.GetHashCode();
	}

	internal static Asn1ObjectDescriptor CreatePrimitive(byte[] contents) {
		return new Asn1ObjectDescriptor(Asn1GraphicString.CreatePrimitive(contents));
	}
}
