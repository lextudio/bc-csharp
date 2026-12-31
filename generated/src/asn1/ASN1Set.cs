namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;

/// <summary>ASN.1 <c>SET</c> and <c>SET OF</c> constructs.</summary>
/// <remarks>
/// <para>
/// Note: This does not know which syntax the set is!
/// (The difference: ordering of SET elements or not ordering.)
/// </para><para>
/// DER form is always definite form length fields, while
/// BER support uses indefinite form.
/// </para><para>
/// The CER form support does not exist.
/// </para><para>
/// X.690
/// 8: Basic encoding rules
/// 8.11 Encoding of a set value
/// 8.11.1 The encoding of a set value shall be constructed
/// </para><para>
/// 8.11.2 The contents octets shall consist of the complete
/// encoding of a data value from each of the types listed in the
/// ASN.1 definition of the set type, in an order chosen by the sender,
/// unless the type was referenced with the keyword
/// OPTIONAL or the keyword DEFAULT.
/// </para><para>
/// 8.11.3 The encoding of a data value may, but need not,
/// be present for a type which was referenced with the keyword
/// OPTIONAL or the keyword DEFAULT.
///
/// NOTE — The order of data values in a set value is not significant,
/// and places no constraints on the order during transfer
///
/// 8.12 Encoding of a set-of value
/// </para><para>
/// 8.12.1 The encoding of a set-of value shall be constructed.
/// </para><para>
/// 8.12.2 The text of 8.10.2 applies:
/// The contents octets shall consist of zero,
/// one or more complete encodings of data values from the type listed in
/// the ASN.1 definition.
/// </para><para>
/// 8.12.3 The order of data values need not be preserved by
/// the encoding and subsequent decoding.
///
/// 9: Canonical encoding rules
/// 9.1 Length forms
/// If the encoding is constructed, it shall employ the indefinite-length form.
/// If the encoding is primitive, it shall include the fewest length octets necessary.
/// [Contrast with 8.1.3.2 b).]
/// 9.3 Set components
/// The encodings of the component values of a set value shall
/// appear in an order determined by their tags as specified
/// in 8.6 of ITU-T Rec. X.680 | ISO/IEC 8824-1.
/// Additionally, for the purposes of determining the order in which
/// components are encoded when one or more component is an untagged
/// choice type, each untagged choice type is ordered as though it
/// has a tag equal to that of the smallest tag in that choice type
/// or any untagged choice types nested within.
///
/// 10: Distinguished encoding rules
/// 10.1 Length forms
/// The definite form of length encoding shall be used,
/// encoded in the minimum number of octets.
/// [Contrast with 8.1.3.2 b).]
/// 10.3 Set components
/// The encodings of the component values of a set value shall appear
/// in an order determined by their tags as specified
/// in 8.6 of ITU-T Rec. X.680 | ISO/IEC 8824-1.
///
/// NOTE — Where a component of the set is an untagged choice type,
/// the location of that component in the ordering will depend on
/// the tag of the choice component being encoded.
///
/// 11: Restrictions on BER employed by both CER and DER
/// 11.5 Set and sequence components with default value
/// The encoding of a set value or sequence value shall not include
/// an encoding for any component value which is equal to
/// its default value.
/// 11.6 Set-of components
/// </para><para>
/// The encodings of the component values of a set-of value
/// shall appear in ascending order, the encodings being compared
/// as octet strings with the shorter components being padded at
/// their trailing end with 0-octets.
///
/// NOTE — The padding octets are for comparison purposes only
/// and do not appear in the encodings.
/// </para>
/// </remarks>
public abstract partial class Asn1Set : Asn1Object, global::Org.BouncyCastle.Utilities.IIterable<Asn1Encodable> {
	internal sealed class Asn1UniversalType_1 : Asn1UniversalType {
		internal Asn1UniversalType_1(System.Type base0_, int base1_) : base(base0_, base1_) {
		}

		internal override Asn1Object FromImplicitConstructed(Asn1Sequence sequence) {
			return sequence.ToASN1Set();
		}
	}

	internal static readonly Asn1UniversalType TYPE = new Asn1UniversalType_1(typeof(Asn1Set), IBerTags.Set);

	/// <summary>return an ASN1Set from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <returns>an ASN1Set instance, or null.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static Asn1Set GetInstance(object obj) {
		if (obj == null || obj is Asn1Set) {
			return (Asn1Set)obj;
		}
		else if (obj is IAsn1Convertible) {
			Asn1Object primitive = ((IAsn1Convertible)obj).ToAsn1Object();
			if (primitive is Asn1Set) {
				return (Asn1Set)primitive;
			}
		}
		else if (obj is byte[]) {
			try {
				return (Asn1Set)TYPE.FromByteArray((byte[])obj);
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalArgumentException("failed to construct set from byte[]", e);
			}
		}
		throw new System.ArgumentException("unknown object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>
	/// Return an ASN1 set from a tagged object. There is a special
	/// case here, if an object appears to have been explicitly tagged on
	/// reading but we were expecting it to be implicitly tagged in the
	/// normal course of events it indicates that we lost the surrounding
	/// set - so we need to add it back (this will happen if the tagged
	/// object is a sequence that contains other sequences). If you are
	/// dealing with implicitly tagged sets you really should
	/// be using this method.
	/// </summary>
	/// <param name="taggedObject">the tagged object.</param>
	/// <param name="declaredExplicit">
	/// true if the object is meant to be explicitly tagged
	///          false otherwise.
	/// </param>
	/// <returns>an ASN1Set instance.</returns>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the tagged object cannot
	///          be converted.
	/// </remarks>
	public static Asn1Set GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1Set)TYPE.GetContextTagged(taggedObject, declaredExplicit);
	}

	public static Asn1Set GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return (Asn1Set)TYPE.GetTagged(taggedObject, declaredExplicit);
	}

	protected readonly Asn1Encodable[] elements;

	protected volatile Asn1Encodable[] sortedElements;

	protected Asn1Set() {
		this.elements = Asn1EncodableVector.EMPTY_ELEMENTS;
		this.sortedElements = elements;
	}

	/// <summary>Create a SET containing one object</summary>
	/// <param name="element">object to be added to the SET.</param>
	protected Asn1Set(Asn1Encodable element) {
		if (null == element) {
			throw new System.ArgumentNullException(null, "'element' cannot be null");
		}
		this.elements = new Asn1Encodable[] { element };
		this.sortedElements = elements;
	}

	/// <summary>Create a SET containing a vector of objects.</summary>
	/// <param name="elementVector">a vector of objects to make up the SET.</param>
	/// <param name="doSort">true if should be sorted DER style, false otherwise.</param>
	protected Asn1Set(Asn1EncodableVector elementVector, bool doSort) {
		if (null == elementVector) {
			throw new System.ArgumentNullException(null, "'elementVector' cannot be null");
		}
		Asn1Encodable[] tmp;
		if (doSort && elementVector.Count >= 2) {
			tmp = elementVector.CopyElements();
			Sort(tmp);
		}
		else {
			tmp = elementVector.TakeElements();
		}
		this.elements = tmp;
		this.sortedElements = (doSort || tmp.Length < 2) ? tmp : null;
	}

	/// <summary>Create a SET containing an array of objects.</summary>
	/// <param name="elements">an array of objects to make up the SET.</param>
	/// <param name="doSort">true if should be sorted DER style, false otherwise.</param>
	protected Asn1Set(Asn1Encodable[] elements, bool doSort) {
		if (Arrays.IsNullOrContainsNull(elements)) {
			throw new System.ArgumentNullException(null, "'elements' cannot be null, or contain null");
		}
		Asn1Encodable[] tmp = Asn1EncodableVector.CloneElements(elements);
		if (doSort && tmp.Length >= 2) {
			Sort(tmp);
		}
		this.elements = tmp;
		this.sortedElements = (doSort || tmp.Length < 2) ? tmp : null;
	}

	internal Asn1Set(bool isSorted, Asn1Encodable[] elements) {
		this.elements = elements;
		this.sortedElements = (isSorted || elements.Length < 2) ? elements : null;
	}

	internal Asn1Set(Asn1Encodable[] elements, Asn1Encodable[] sortedElements) {
		this.elements = elements;
		this.sortedElements = sortedElements;
	}

	internal sealed class Enumeration_2 : Enumeration<object> {
		internal Enumeration_2(Asn1Set outer_) {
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

		internal readonly Asn1Set outer_;
	}

	public virtual Enumeration<object> Objects {
		get {
			return new Enumeration_2(this);
		}
	}

	/// <summary>return the object at the set position indicated by index.</summary>
	/// <param name="index">the set number (starting at zero) of the object</param>
	/// <returns>the object at the set position indicated by index.</returns>
	public virtual Asn1Encodable GetObjectAt(int index) {
		return elements[index];
	}

	/// <summary>return the number of objects in this set.</summary>
	/// <returns>the number of objects in this set.</returns>
	public virtual int Count {
		get {
			return elements.Length;
		}
	}

	public virtual Asn1Encodable[] ToArray() {
		return Asn1EncodableVector.CloneElements(elements);
	}

	internal sealed class Asn1SetParser_3 : IAsn1SetParser {
		internal Asn1SetParser_3(Asn1Set outer_, int val_count) {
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

		internal readonly Asn1Set outer_;
	}

	public virtual IAsn1SetParser Parser {
		get {
			int count = Count;
			return new Asn1SetParser_3(this, count);
		}
	}

	public override int GetHashCode() {
		//        return Arrays.hashCode(elements);
		int i = elements.Length;
		int hc = i + 1;
		// NOTE: Order-independent contribution of elements to avoid sorting
		while (--i >= 0) {
			hc += elements[i].ToAsn1Object().GetHashCode();
		}
		return hc;
	}

	/// <summary>
	/// Change current SET object to be encoded as <see cref="DerSet"/>.
	/// This is part of Distinguished Encoding Rules form serialization.
	/// </summary>
	internal override Asn1Object ToDERObject() => MakeDer();

	internal Asn1Object MakeDer() {
		Asn1Encodable[] sorted = sortedElements;
		if (sorted == null) {
			/*
			 * Sort a copy and only then publish it, through the volatile field so that its sorted
			 * contents are visible with it: another thread re-encoding this SET at the same
			 * time must find either no cached order or a complete one, never one part way through
			 * the sort.
			 */
			sorted = (Asn1Encodable[])((Asn1Encodable[])elements.Clone());
			Sort(sorted);
			sortedElements = sorted;
		}
		return new DerSet(true, sorted);
	}

	/// <summary>
	/// Change current SET object to be encoded as <see cref="DLSet"/>.
	/// This is part of Direct Length form serialization.
	/// </summary>
	internal override Asn1Object ToDLObject() => MakeDL();

	internal Asn1Object MakeDL() {
		return new DLSet(elements, sortedElements);
	}

	public override bool Asn1Equals(Asn1Object other) {
		if (!(other is Asn1Set)) {
			return false;
		}
		Asn1Set that = (Asn1Set)other;
		int count = this.Count;
		if (that.Count != count) {
			return false;
		}
		DerSet dis = (DerSet)this.ToDERObject();
		DerSet dat = (DerSet)that.ToDERObject();
		for (int i = 0; i < count; ++i) {
			Asn1Object p1 = dis.elements[i].ToAsn1Object();
			Asn1Object p2 = dat.elements[i].ToAsn1Object();
			if (p1 != p2 && !p1.Asn1Equals(p2)) {
				return false;
			}
		}
		return true;
	}

	internal override bool EncodeConstructed() {
		return true;
	}

	public override string ToString() {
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
		return new Arrays.Iterator<Asn1Encodable>(ToArray());
	}

	private static byte[] GetDEREncoded(Asn1Encodable obj) {
		try {
			return obj.ToAsn1Object().GetEncoded(IAsn1Encoding.Der);
		}
		catch (System.IO.IOException e) {
			throw new System.ArgumentException("cannot encode object added to SET");
		}
	}

	private static void Sort(Asn1Encodable[] t) {
		int count = t.Length;
		if (count < 2) {
			return;
		}
		/*
		 * Encode each element once, then order the encodings.
		 *
		 * This was an insertion sort that re-derived an element's encoding every time it was
		 * shifted, so ordering N elements cost O(N^2) encodings - on input already in descending
		 * order, that sort's worst case, a large SET took seconds to minutes of CPU to re-encode,
		 * reached from toDERObject()/getEncoded(DER) and equals(). Encoding once and sorting is
		 * O(N log N) comparisons over N encodings.
		 *
		 * The sort is stable, so elements whose encodings compare equal keep their relative order,
		 * as they did under the insertion sort. The encodings are all held at once; together they
		 * amount to the SET's own contents, which the caller is already holding.
		 */
		Asn1Set.SortedElement[] sorted = new Asn1Set.SortedElement[count];
		for (int i = 0; i < count; ++i) {
			sorted[i] = new Asn1Set.SortedElement(t[i], GetDEREncoded(t[i]));
		}
		Arrays.Sort(sorted, Asn1Set.SortedElement.COMPARATOR);
		for (int i = 0; i < count; ++i) {
			t[i] = sorted[i].element;
		}
	}

	/// <summary>
	/// An element paired with the DER encoding the sort orders it by, so that the encoding is
	/// derived once and travels with its element.
	/// </summary>
	internal partial class SortedElement {
		internal sealed class Comparator_4 : Comparator<object> {
			internal Comparator_4() {
			}

			public int Compare(object a, object b) {
				return Asn1Set.CompareEncodings(((Asn1Set.SortedElement)a).encoding, ((Asn1Set.SortedElement)b).encoding);
			}
		}

		internal static readonly Comparator<object> COMPARATOR = new Comparator_4();

		internal readonly Asn1Encodable element;

		internal readonly byte[] encoding;

		internal SortedElement(Asn1Encodable element, byte[] encoding) {
			this.element = element;
			this.encoding = encoding;
		}
	}

	/// <summary>
	/// Order two DER encodings: negative, zero or positive as the first sorts before, with, or
	/// after the second.
	/// </summary>
	/// <remarks>
	/// Comparison stops at the last octet the two encodings have in common, which is what the
	/// previous implementation did; two encodings equal up to that point order equally and the
	/// stable sort then leaves them as they were. For definite-length DER sharing a tag the length
	/// octets differ before the content does, so one encoding cannot be a strict prefix of another.
	/// </remarks>
	private static int CompareEncodings(byte[] a, byte[] b) {
		//        assert a.length >= 2 && b.length >= 2;
		/*
		 * NOTE: Set elements in DER encodings are ordered first according to their tags (class and
		 * number); the CONSTRUCTED bit is not part of the tag.
		 *
		 * For SET-OF, this is unimportant. All elements have the same tag and DER requires them to
		 * either all be in constructed form or all in primitive form, according to that tag. The
		 * elements are effectively ordered according to their content octets.
		 *
		 * For SET, the elements will have distinct tags, and each will be in constructed or
		 * primitive form accordingly. Failing to ignore the CONSTRUCTED bit could therefore lead to
		 * ordering inversions.
		 */
		int a0 = a[0] & (~IBerTags.Constructed & 0xff);
		int b0 = b[0] & (~IBerTags.Constructed & 0xff);
		if (a0 != b0) {
			return a0 < b0 ? -1 : 1;
		}
		int last = JavaMath.Min(a.Length, b.Length) - 1;
		for (int i = 1; i < last; ++i) {
			if (a[i] != b[i]) {
				return (a[i] & 0xFF) < (b[i] & 0xFF) ? -1 : 1;
			}
		}
		int aLast = a[last] & 0xFF;
		int bLast = b[last] & 0xFF;
		return aLast < bLast ? -1 : (aLast > bLast ? 1 : 0);
	}
}
