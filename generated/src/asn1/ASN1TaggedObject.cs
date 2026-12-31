namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using Objects = Org.BouncyCastle.Utilities.Objects;

/// <summary>
/// ASN.1 TaggedObject - in ASN.1 notation this is any object preceded by
/// a [n] where n is some number - these are assumed to follow the construction
/// rules (as with sequences).
/// </summary>
public abstract partial class Asn1TaggedObject : Asn1Object, IAsn1TaggedObjectParser {
	private const int DECLARED_EXPLICIT = 1;

	private const int DECLARED_IMPLICIT = 2;

	// TODO It will probably be better to track parsing constructed vs primitive instead
	private const int PARSED_EXPLICIT = 3;

	private const int PARSED_IMPLICIT = 4;

	public static Asn1TaggedObject GetContextInstance(object obj) {
		return Asn1Utilities.CheckContextTagClass(CheckInstance(obj));
	}

	public static Asn1TaggedObject GetContextInstance(object obj, int tagNo) {
		return Asn1Utilities.CheckContextTag(CheckInstance(obj), tagNo);
	}

	public static Asn1TaggedObject GetContextOptional(Asn1Encodable element) {
		Asn1TaggedObject taggedObject = GetOptional(element);
		if (taggedObject != null && taggedObject.HasContextTag()) {
			return taggedObject;
		}
		return null;
	}

	public static Asn1TaggedObject GetContextOptional(Asn1Encodable element, int tagNo) {
		Asn1TaggedObject taggedObject = GetOptional(element);
		if (taggedObject != null && taggedObject.HasContextTag(tagNo)) {
			return taggedObject;
		}
		return null;
	}

	public static Asn1TaggedObject GetInstance(object obj) {
		if (obj == null || obj is Asn1TaggedObject) {
			return (Asn1TaggedObject)obj;
		}
		else if (obj is Asn1Encodable) {
			Asn1Object primitive = ((Asn1Encodable)obj).ToAsn1Object();
			if (primitive is Asn1TaggedObject) {
				return (Asn1TaggedObject)primitive;
			}
		}
		else if (obj is byte[]) {
			try {
				return CheckedCast(Asn1Object.FromByteArray((byte[])obj));
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalArgumentException("failed to construct tagged object from byte[]", e);
			}
		}
		throw new System.ArgumentException("unknown object in getInstance: " + obj.GetType().GetName());
	}

	public static Asn1TaggedObject GetInstance(object obj, int tagClass) {
		return Asn1Utilities.CheckTagClass(CheckInstance(obj), tagClass);
	}

	public static Asn1TaggedObject GetInstance(object obj, int tagClass, int tagNo) {
		return Asn1Utilities.CheckTag(CheckInstance(obj), tagClass, tagNo);
	}

	public static Asn1TaggedObject GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return Asn1Utilities.GetExplicitContextBaseTagged(CheckInstance(taggedObject, declaredExplicit));
	}

	public static Asn1TaggedObject GetInstance(Asn1TaggedObject taggedObject, int tagClass, bool declaredExplicit) {
		return Asn1Utilities.GetExplicitBaseTagged(CheckInstance(taggedObject, declaredExplicit), tagClass);
	}

	public static Asn1TaggedObject GetInstance(Asn1TaggedObject taggedObject, int tagClass, int tagNo, bool declaredExplicit) {
		return Asn1Utilities.GetExplicitBaseTagged(CheckInstance(taggedObject, declaredExplicit), tagClass, tagNo);
	}

	public static Asn1TaggedObject GetOptional(Asn1Encodable element) {
		if (element == null) {
			throw new System.ArgumentNullException(null, "'element' cannot be null");
		}
		if (element is Asn1TaggedObject) {
			return (Asn1TaggedObject)element;
		}
		return null;
	}

	public static Asn1TaggedObject GetOptional(Asn1Encodable element, int tagClass) {
		Asn1TaggedObject taggedObject = GetOptional(element);
		if (taggedObject != null && taggedObject.HasTagClass(tagClass)) {
			return taggedObject;
		}
		return null;
	}

	public static Asn1TaggedObject GetOptional(Asn1Encodable element, int tagClass, int tagNo) {
		Asn1TaggedObject taggedObject = GetOptional(element);
		if (taggedObject != null && taggedObject.HasTag(tagClass, tagNo)) {
			return taggedObject;
		}
		return null;
	}

	private static Asn1TaggedObject CheckInstance(object obj) {
		if (obj == null) {
			throw new System.ArgumentNullException(null, "'obj' cannot be null");
		}
		return GetInstance(obj);
	}

	private static Asn1TaggedObject CheckInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		if (!declaredExplicit) {
			throw new System.ArgumentException("this method not valid for implicitly tagged tagged objects");
		}
		if (taggedObject == null) {
			throw new System.ArgumentNullException(null, "'taggedObject' cannot be null");
		}
		return taggedObject;
	}

	internal readonly int explicitness;

	internal readonly int tagClass;

	internal readonly int tagNo;

	internal readonly Asn1Encodable obj;

	/// <summary>Create a tagged object with the style given by the value of explicit.</summary>
	/// <param name="explicit">true if the object is explicitly tagged.</param>
	/// <param name="tagNo">the tag number for this object.</param>
	/// <param name="obj">the tagged object.</param>
	/// <remarks>
	/// If the object implements ASN1Choice the tag style will always be changed
	/// to explicit in accordance with the ASN.1 encoding rules.
	/// </remarks>
	protected Asn1TaggedObject(bool @explicit, int tagNo, Asn1Encodable obj) : this(@explicit, IBerTags.ContextSpecific, tagNo, obj) {
	}

	protected Asn1TaggedObject(bool @explicit, int tagClass, int tagNo, Asn1Encodable obj) : this(@explicit ? DECLARED_EXPLICIT : DECLARED_IMPLICIT, tagClass, tagNo, obj) {
	}

	internal Asn1TaggedObject(int explicitness, int tagClass, int tagNo, Asn1Encodable obj) {
		if (null == obj) {
			throw new System.ArgumentNullException(null, "'obj' cannot be null");
		}
		if (tagClass == IBerTags.Universal || (tagClass & IBerTags.Private) != tagClass) {
			throw new System.ArgumentException("invalid tag class: " + tagClass);
		}
		this.explicitness = (obj is IAsn1Choice) ? DECLARED_EXPLICIT : explicitness;
		this.tagClass = tagClass;
		this.tagNo = tagNo;
		this.obj = obj;
	}

	public sealed override bool Asn1Equals(Asn1Object other) {
		if (!(other is Asn1TaggedObject)) {
			return false;
		}
		Asn1TaggedObject that = (Asn1TaggedObject)other;
		if (this.tagNo != that.tagNo || this.tagClass != that.tagClass) {
			return false;
		}
		if (this.explicitness != that.explicitness) {
			/*
			 * TODO This seems incorrect for some cases of implicit tags e.g. if one is a
			 * declared-implicit SET and the other a parsed object.
			 */
			if (this.IsExplicit != that.IsExplicit) {
				return false;
			}
		}
		Asn1Object p1 = this.obj.ToAsn1Object();
		Asn1Object p2 = that.obj.ToAsn1Object();
		if (p1 == p2) {
			return true;
		}
		if (!this.IsExplicit) {
			try {
				byte[] d1 = this.GetEncoded();
				byte[] d2 = that.GetEncoded();
				return Arrays.AreEqual(d1, d2);
			}
			catch (System.IO.IOException e) {
				return false;
			}
		}
		return p1.Asn1Equals(p2);
	}

	public override int GetHashCode() {
		return (tagClass * 7919) ^ tagNo ^ (this.IsExplicit ? 0x0F : 0xF0) ^ obj.ToAsn1Object().GetHashCode();
	}

	public virtual int TagClass {
		get {
			return tagClass;
		}
	}

	/// <summary>Return the tag number associated with this object.</summary>
	/// <returns>the tag number.</returns>
	public virtual int TagNo {
		get {
			return tagNo;
		}
	}

	public virtual bool HasContextTag() {
		return this.tagClass == IBerTags.ContextSpecific;
	}

	public virtual bool HasContextTag(int tagNo) {
		return this.tagClass == IBerTags.ContextSpecific && this.tagNo == tagNo;
	}

	public virtual bool HasTag(int tagClass, int tagNo) {
		return this.tagClass == tagClass && this.tagNo == tagNo;
	}

	public virtual bool HasTagClass(int tagClass) {
		return this.tagClass == tagClass;
	}

	/// <summary>return whether or not the object may be explicitly tagged.</summary>
	/// <remarks>
	/// Note: if the object has been read from an input stream, the only
	/// time you can be sure if isExplicit is returning the true state of
	/// affairs is if it returns false. An implicitly tagged object may appear
	/// to be explicitly tagged, so you need to understand the context under
	/// which the reading was done as well, see getObject below.
	/// </remarks>
	public virtual bool IsExplicit {
		get {
			// TODO New methods like 'isKnownExplicit' etc. to distinguish uncertain cases?
			switch (explicitness) {
			case DECLARED_EXPLICIT:
			case PARSED_EXPLICIT:
				return true;
			default:
				return false;
			}
		}
	}

	internal virtual bool IsParsed() {
		switch (explicitness) {
		case PARSED_EXPLICIT:
		case PARSED_IMPLICIT:
			return true;
		default:
			return false;
		}
	}

	/// <summary>
	/// Needed for open types, until we have better type-guided parsing support. Use sparingly for other
	/// purposes, and prefer <see cref="Asn1TaggedObject.ExplicitBaseTagged"/>, <see cref="Asn1TaggedObject.GetImplicitBaseTagged"/> or
	/// <see cref="Asn1TaggedObject.GetBaseUniversal"/> where possible. Before using, check for matching tag
	/// <see cref="Asn1TaggedObject.TagClass">class</see> and <see cref="Asn1TaggedObject.TagNo">number</see>.
	/// </summary>
	public virtual Asn1Encodable BaseObject {
		get {
			return obj is Asn1Encodable ? (Asn1Encodable)obj : obj.ToAsn1Object();
		}
	}

	/// <summary>
	/// Needed for open types, until we have better type-guided parsing support. Use
	/// sparingly for other purposes, and prefer <see cref="Asn1TaggedObject.ExplicitBaseTagged"/> or
	/// <see cref="Asn1TaggedObject.GetBaseUniversal"/> where possible. Before using, check
	/// for matching tag <see cref="Asn1TaggedObject.TagClass">class</see> and <see cref="Asn1TaggedObject.TagNo">number</see>.
	/// </summary>
	public virtual Asn1Encodable ExplicitBaseObject {
		get {
			if (!this.IsExplicit) {
				throw new System.InvalidOperationException("object implicit - explicit expected.");
			}
			return obj is Asn1Encodable ? (Asn1Encodable)obj : obj.ToAsn1Object();
		}
	}

	public virtual Asn1TaggedObject ExplicitBaseTagged {
		get {
			if (!this.IsExplicit) {
				throw new System.InvalidOperationException("object implicit - explicit expected.");
			}
			return FromExplicit(obj.ToAsn1Object());
		}
	}

	public virtual Asn1TaggedObject GetImplicitBaseTagged(int baseTagClass, int baseTagNo) {
		if (baseTagClass == IBerTags.Universal || (baseTagClass & IBerTags.Private) != baseTagClass) {
			throw new System.ArgumentException("invalid base tag class: " + baseTagClass);
		}
		switch (explicitness) {
		case DECLARED_EXPLICIT:
			throw new System.InvalidOperationException("object explicit - implicit expected.");
		case DECLARED_IMPLICIT:
			{
				Asn1TaggedObject declared = FromExplicit(obj.ToAsn1Object());
				return Asn1Utilities.CheckTag(declared, baseTagClass, baseTagNo);
			}
		// Parsed; return a virtual tag (i.e. that couldn't have been present in the encoding)
		default:
			return ReplaceTag(baseTagClass, baseTagNo);
		}
	}

	/// <summary>
	/// Note: tagged objects are generally context dependent. Before trying to
	/// extract a tagged object this way, make sure you have checked that both the
	/// <see cref="Asn1TaggedObject.TagClass">tag class</see> and <see cref="Asn1TaggedObject.TagNo">tag number</see> match
	/// what you are looking for.
	/// </summary>
	/// <param name="declaredExplicit">
	/// Whether the tagged type for this object was declared
	///                         EXPLICIT.
	/// </param>
	/// <param name="tagNo">
	/// The universal <see cref="IBerTags">tag number</see> of the
	///                         expected base object.
	/// </param>
	public virtual Asn1Object GetBaseUniversal(bool declaredExplicit, int tagNo) {
		Asn1UniversalType universalType = Asn1UniversalTypes.Get(tagNo);
		if (null == universalType) {
			throw new System.ArgumentException("unsupported UNIVERSAL tag number: " + tagNo);
		}
		return GetBaseUniversal(declaredExplicit, universalType);
	}

	public virtual Asn1Object GetBaseUniversal(bool declaredExplicit, Asn1UniversalType universalType) {
		if (declaredExplicit) {
			if (!this.IsExplicit) {
				throw new System.InvalidOperationException("object implicit - explicit expected.");
			}
			return universalType.FromExplicit(obj.ToAsn1Object());
		}
		if (DECLARED_EXPLICIT == explicitness) {
			throw new System.InvalidOperationException("object explicit - implicit expected.");
		}
		Asn1Object primitive = obj.ToAsn1Object();
		switch (explicitness) {
		case PARSED_EXPLICIT:
			return universalType.FromImplicitConstructed(RebuildConstructed(primitive));
		case PARSED_IMPLICIT:
			{
				if (primitive is Asn1Sequence) {
					return universalType.FromImplicitConstructed((Asn1Sequence)primitive);
				}
				return universalType.FromImplicitPrimitive((DerOctetString)primitive);
			}
		default:
			return universalType.FromExplicit(primitive);
		}
	}

	public virtual IAsn1Convertible ParseBaseUniversal(bool declaredExplicit, int baseTagNo) {
		Asn1Object primitive = GetBaseUniversal(declaredExplicit, baseTagNo);
		switch (baseTagNo) {
		case IBerTags.BitString:
			return ((DerBitString)primitive).Parser();
		case IBerTags.OctetString:
			return ((Asn1OctetString)primitive).Parser;
		case IBerTags.Sequence:
			return ((Asn1Sequence)primitive).Parser;
		case IBerTags.Set:
			return ((Asn1Set)primitive).Parser;
		}
		return primitive;
	}

	public virtual IAsn1Convertible ParseExplicitBaseObject() {
		return ExplicitBaseObject;
	}

	public virtual IAsn1TaggedObjectParser ParseExplicitBaseTagged() {
		return ExplicitBaseTagged;
	}

	public virtual IAsn1TaggedObjectParser ParseImplicitBaseTagged(int baseTagClass, int baseTagNo) {
		return GetImplicitBaseTagged(baseTagClass, baseTagNo);
	}

	public Asn1Object GetLoadedObject() {
		return this;
	}

	internal abstract Asn1Sequence RebuildConstructed(Asn1Object primitive);

	internal abstract Asn1TaggedObject ReplaceTag(int tagClass, int tagNo);

	internal override Asn1Object ToDERObject() => MakeDer();

	internal Asn1Object MakeDer() {
		return new DerTaggedObject(explicitness, tagClass, tagNo, obj);
	}

	internal override Asn1Object ToDLObject() => MakeDL();

	internal Asn1Object MakeDL() {
		return new DLTaggedObject(explicitness, tagClass, tagNo, obj);
	}

	public override string ToString() {
		return Asn1Utilities.GetTagText(tagClass, tagNo) + obj;
	}

	internal static Asn1Object CreateConstructedDL(int tagClass, int tagNo, Asn1EncodableVector contentsElements) {
		bool maybeExplicit = (contentsElements.Count == 1);
		return maybeExplicit ? new DLTaggedObject(PARSED_EXPLICIT, tagClass, tagNo, contentsElements.Get(0)) : new DLTaggedObject(PARSED_IMPLICIT, tagClass, tagNo, DLFactory.CreateSequence(contentsElements));
	}

	internal static Asn1Object CreateConstructedIL(int tagClass, int tagNo, Asn1EncodableVector contentsElements) {
		bool maybeExplicit = (contentsElements.Count == 1);
		return maybeExplicit ? new BerTaggedObject(PARSED_EXPLICIT, tagClass, tagNo, contentsElements.Get(0)) : new BerTaggedObject(PARSED_IMPLICIT, tagClass, tagNo, BerFactory.CreateSequence(contentsElements));
	}

	internal static Asn1Object CreatePrimitive(int tagClass, int tagNo, byte[] contentsOctets) {
		// Note: !CONSTRUCTED => IMPLICIT
		return new DLTaggedObject(PARSED_IMPLICIT, tagClass, tagNo, new DerOctetString(contentsOctets));
	}

	private static Asn1TaggedObject CheckedCast(Asn1Object primitive) {
		if (primitive is Asn1TaggedObject) {
			return (Asn1TaggedObject)primitive;
		}
		throw new System.ArgumentException("unexpected object: " + Objects.GetClassName(primitive));
	}

	private static Asn1TaggedObject FromExplicit(Asn1Object primitive) {
		if (primitive is Asn1TaggedObject) {
			return (Asn1TaggedObject)primitive;
		}
		throw new System.InvalidOperationException("unexpected explicit encoding");
	}
}
