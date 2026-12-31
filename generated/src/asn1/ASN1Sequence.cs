namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;

/// <summary>ASN.1 <c>SEQUENCE</c> and <c>SEQUENCE OF</c> constructs.</summary>
/// <remarks>
/// <para>
/// DER form is always definite form length fields, while
/// BER support uses indefinite form.
///
/// </para><para>X.690</para>
/// <para>8: Basic encoding rules</para>
/// <para>8.9 Encoding of a sequence value </para>
/// 8.9.1 The encoding of a sequence value shall be constructed.
/// <para>
/// 8.9.2 The contents octets shall consist of the complete
/// encoding of one data value from each of the types listed in
/// the ASN.1 definition of the sequence type, in the order of
/// their appearance in the definition, unless the type was referenced
/// with the keyword OPTIONAL or the keyword DEFAULT.
/// </para><para>
/// 8.9.3 The encoding of a data value may, but need not,
/// be present for a type which was referenced with the keyword
/// OPTIONAL or the keyword DEFAULT.
/// If present, it shall appear in the encoding at the point
/// corresponding to the appearance of the type in the ASN.1 definition.
/// </para><para>
/// 8.10 Encoding of a sequence-of value
/// </para><para>
/// 8.10.1 The encoding of a sequence-of value shall be constructed.
/// </para><para>
/// 8.10.2 The contents octets shall consist of zero,
/// one or more complete encodings of data values from the type listed in
/// the ASN.1 definition.
/// </para><para>
/// 8.10.3 The order of the encodings of the data values shall be
/// the same as the order of the data values in the sequence-of value to
/// be encoded.
/// </para>
/// <para>9: Canonical encoding rules</para>
/// <para>9.1 Length forms</para>
/// If the encoding is constructed, it shall employ the indefinite-length form.
/// If the encoding is primitive, it shall include the fewest length octets necessary.
/// [Contrast with 8.1.3.2 b).]
///
/// <para>11: Restrictions on BER employed by both CER and DER</para>
/// <para>11.5 Set and sequence components with default value</para>
/// <para>
/// The encoding of a set value or sequence value shall not include
/// an encoding for any component value which is equal to
/// its default value.
/// </para>
/// </remarks>
public abstract partial class Asn1Sequence : Asn1Object, global::Org.BouncyCastle.Utilities.IIterable<Asn1Encodable> {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitConstructed(Asn1Sequence sequence) {
			return sequence;
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1Sequence), IBerTags.Sequence);

	/// <summary>Return an ASN1Sequence from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <returns>an ASN1Sequence instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static Asn1Sequence GetInstance(object obj) {
		if (obj == null || obj is Asn1Sequence) {
			return (Asn1Sequence)obj;
		}
		else if (obj is IAsn1Convertible) {
			Asn1Object primitive = ((IAsn1Convertible)obj).ToAsn1Object();
			if (primitive is Asn1Sequence) {
				return (Asn1Sequence)primitive;
			}
		}
		else if (obj is byte[]) {
			try {
				return (Asn1Sequence)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalArgumentException("failed to construct sequence from byte[]", e);
			}
		}
		throw new System.ArgumentException("unknown object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>
	/// Return an ASN1 SEQUENCE from a tagged object. There is a special
	/// case here, if an object appears to have been explicitly tagged on
	/// reading but we were expecting it to be implicitly tagged in the
	/// normal course of events it indicates that we lost the surrounding
	/// sequence - so we need to add it back (this will happen if the tagged
	/// object is a sequence that contains other sequences). If you are
	/// dealing with implicitly tagged sequences you really should
	/// be using this method.
	/// </summary>
	/// <param name="taggedObject">the tagged object.</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly tagged,
	///          false otherwise.
	/// </param>
	/// <returns>an ASN1Sequence instance.</returns>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the tagged object cannot
	///          be converted.
	/// </remarks>
	public static Asn1Sequence GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1Sequence)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1Sequence GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1Sequence)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	// NOTE: Only non-final to support LazyEncodedSequence
	internal Asn1Encodable[] elements;

	/// <summary>Create an empty SEQUENCE</summary>
	protected Asn1Sequence() {
		this.elements = Asn1EncodableVector.EMPTY_ELEMENTS;
	}

	/// <summary>Create a SEQUENCE containing one object.</summary>
	/// <param name="element">the object to be put in the SEQUENCE.</param>
	protected Asn1Sequence(Asn1Encodable element) {
		if (null == element) {
			throw new System.ArgumentNullException(null, "'element' cannot be null");
		}
		this.elements = new Asn1Encodable[] { element };
	}

	/// <summary>Create a SEQUENCE containing two objects.</summary>
	/// <param name="element1">the first object to be put in the SEQUENCE.</param>
	/// <param name="element2">the second object to be put in the SEQUENCE.</param>
	protected Asn1Sequence(Asn1Encodable element1, Asn1Encodable element2) {
		if (null == element1) {
			throw new System.ArgumentNullException(null, "'element1' cannot be null");
		}
		if (null == element2) {
			throw new System.ArgumentNullException(null, "'element2' cannot be null");
		}
		this.elements = new Asn1Encodable[] { element1, element2 };
	}

	/// <summary>Create a SEQUENCE containing a vector of objects.</summary>
	/// <param name="elementVector">the vector of objects to be put in the SEQUENCE.</param>
	protected Asn1Sequence(Asn1EncodableVector elementVector) {
		if (null == elementVector) {
			throw new System.ArgumentNullException(null, "'elementVector' cannot be null");
		}
		this.elements = elementVector.TakeElements();
	}

	/// <summary>Create a SEQUENCE containing an array of objects.</summary>
	/// <param name="elements">the array of objects to be put in the SEQUENCE.</param>
	protected Asn1Sequence(Asn1Encodable[] elements) {
		if (Arrays.IsNullOrContainsNull(elements)) {
			throw new System.ArgumentNullException(null, "'elements' cannot be null, or contain null");
		}
		this.elements = Asn1EncodableVector.CloneElements(elements);
	}

	internal Asn1Sequence(Asn1Encodable[] elements, bool clone) {
		this.elements = clone ? Asn1EncodableVector.CloneElements(elements) : elements;
	}

	public virtual Asn1Encodable[] ToArray() {
		return Asn1EncodableVector.CloneElements(elements);
	}

	internal virtual Asn1Encodable[] ToArrayInternal() {
		return elements;
	}

	internal sealed class Enumeration_2 : Enumeration<object> {
		internal Enumeration_2(Asn1Sequence outer_) {
			this.outer_ = outer_;
		}

		internal int pos = 0;

		public bool HasMoreElements() {
			return pos < outer_.elements.Length;
		}

		public object NextElement() {
			if (pos < outer_.elements.Length) {
				return outer_.elements[pos++];
			}
			throw new NoSuchElementException();
		}

		internal readonly Asn1Sequence outer_;
	}

	public virtual Enumeration<object> Objects {
		get {
			return new Enumeration_2(this);
		}
	}

	internal sealed class Asn1SequenceParser_3 : IAsn1SequenceParser {
		internal Asn1SequenceParser_3(Asn1Sequence outer_, int val_count) {
			this.outer_ = outer_;
			this.val_count = val_count;
		}

		internal int pos = 0;

		public IAsn1Convertible ReadObject() {
			if (val_count == pos) {
				return null;
			}
			IAsn1Convertible obj = outer_.elements[pos++];
			if (obj is Asn1Sequence) {
				return ((Asn1Sequence)obj).Parser;
			}
			if (obj is Asn1Set) {
				return ((Asn1Set)obj).Parser;
			}
			return obj;
		}

		public Asn1Object GetLoadedObject() {
			return this.outer_;
		}

		public Asn1Object ToAsn1Object() {
			return this.outer_;
		}

		internal readonly int val_count;

		internal readonly Asn1Sequence outer_;
	}

	public virtual IAsn1SequenceParser Parser {
		get {
			// NOTE: Call size() here to 'force' a LazyEncodedSequence
			int count = Count;
			return new Asn1SequenceParser_3(this, count);
		}
	}

	/// <summary>Return the object at the sequence position indicated by index.</summary>
	/// <param name="index">the sequence number (starting at zero) of the object</param>
	/// <returns>the object at the sequence position indicated by index.</returns>
	public virtual Asn1Encodable GetObjectAt(int index) {
		return elements[index];
	}

	/// <summary>Return the number of objects in this sequence.</summary>
	/// <returns>the number of objects in this sequence.</returns>
	public virtual int Count {
		get {
			return elements.Length;
		}
	}

	public override int GetHashCode() {
		//        return Arrays.hashCode(elements);
		int i = elements.Length;
		int hc = i + 1;
		while (--i >= 0) {
			hc *= 257;
			hc ^= elements[i].ToAsn1Object().GetHashCode();
		}
		return hc;
	}

	public override bool Asn1Equals(Asn1Object other) {
		if (!(other is Asn1Sequence)) {
			return false;
		}
		Asn1Sequence that = (Asn1Sequence)other;
		// NOTE: Call size() here (on both) to 'force' a LazyEncodedSequence
		int count = this.Count;
		if (that.Count != count) {
			return false;
		}
		for (int i = 0; i < count; ++i) {
			Asn1Object p1 = this.elements[i].ToAsn1Object();
			Asn1Object p2 = that.elements[i].ToAsn1Object();
			if (p1 != p2 && !p1.Asn1Equals(p2)) {
				return false;
			}
		}
		return true;
	}

	/// <summary>
	/// Change current SEQUENCE object to be encoded as <see cref="DerSequence"/>.
	/// This is part of Distinguished Encoding Rules form serialization.
	/// </summary>
	internal override Asn1Object ToDERObject() => MakeDer();

	internal Asn1Object MakeDer() {
		return new DerSequence(elements, false);
	}

	/// <summary>
	/// Change current SEQUENCE object to be encoded as <see cref="DLSequence"/>.
	/// This is part of Direct Length form serialization.
	/// </summary>
	internal override Asn1Object ToDLObject() => MakeDL();

	internal Asn1Object MakeDL() {
		return new DLSequence(elements, false);
	}

	internal abstract DerBitString ToASN1BitString();

	internal abstract Asn1External ToASN1External();

	internal abstract Asn1OctetString ToASN1OctetString();

	internal abstract Asn1Set ToASN1Set();

	internal override bool EncodeConstructed() {
		return true;
	}

	public override string ToString() {
		// NOTE: Call size() here to 'force' a LazyEncodedSequence
		int count = Count;
		if (0 == count) {
			return "[]";
		}
		StringBuilder sb = new StringBuilder();
		sb.Append('[');
		for (int i = 0; ; ) {
			sb.Append(elements[i]);
			if (++i >= count) {
				break;
			}
			sb.Append(", ");
		}
		sb.Append(']');
		return sb.ToString();
	}

	public virtual global::Org.BouncyCastle.Sharpen.Iterator<Asn1Encodable> Iterator() {
		return new Arrays.Iterator<Asn1Encodable>(elements);
	}

	internal virtual DerBitString[] GetConstructedBitStrings() {
		// NOTE: Call size() here to 'force' a LazyEncodedSequence
		int count = Count;
		DerBitString[] bitStrings = new DerBitString[count];
		for (int i = 0; i < count; ++i) {
			bitStrings[i] = DerBitString.GetInstance(elements[i]);
		}
		return bitStrings;
	}

	internal virtual Asn1OctetString[] GetConstructedOctetStrings() {
		// NOTE: Call size() here to 'force' a LazyEncodedSequence
		int count = Count;
		Asn1OctetString[] octetStrings = new Asn1OctetString[count];
		for (int i = 0; i < count; ++i) {
			octetStrings[i] = Asn1OctetString.GetInstance(elements[i]);
		}
		return octetStrings;
	}
}
