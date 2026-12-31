namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

/// <summary>
/// A general purpose ASN.1 decoder - note: this class differs from the
/// others in that it returns null after it has read the last object in
/// the stream. If an ASN.1 NULL is encountered a DER/BER Null object is
/// returned.
/// </summary>
public partial class Asn1InputStream : FilterInputStream, IBerTags {
	private readonly int depth;

	private readonly int limit;

	private readonly bool lazyEvaluate;

	private readonly byte[] tmp;

	public Asn1InputStream(System.IO.Stream @is) : this(Org.BouncyCastle.Sharpen.InputStream.From(@is), StreamUtil.FindLimit(Org.BouncyCastle.Sharpen.InputStream.From(@is))) {
		InputStream is_ = Org.BouncyCastle.Sharpen.InputStream.From(@is);
	}

	/// <summary>
	/// Create an ASN1InputStream based on the input byte array. The length of DER objects in
	/// the stream is automatically limited to the length of the input array.
	/// </summary>
	/// <param name="input">array containing ASN.1 encoded data.</param>
	public Asn1InputStream(byte[] input) : this(new ByteArrayInputStream(input), input.Length) {
	}

	/// <summary>
	/// Create an ASN1InputStream based on the input byte array. The length of DER objects in
	/// the stream is automatically limited to the length of the input array.
	/// </summary>
	/// <param name="input">array containing ASN.1 encoded data.</param>
	/// <param name="lazyEvaluate">true if parsing inside constructed objects can be delayed.</param>
	public Asn1InputStream(byte[] input, bool lazyEvaluate) : this(new ByteArrayInputStream(input), StreamUtil.FindDepth(), input.Length, lazyEvaluate, new byte[16]) {
	}

	/// <summary>
	/// Continue a lazily-deferred parse at a specific remaining nesting depth, so that forcing a
	/// LazyEncodedSequence keeps decrementing the nested-construction guard instead of resetting it
	/// to the configured maximum. Without this a deeply nested SEQUENCE captured lazily would parse
	/// one level per force() with the depth reset each time, defeating the StreamUtil depth limit
	/// and allowing a StackOverflowError on a whole-tree walk of crafted input.
	/// </summary>
	internal Asn1InputStream(byte[] input, bool lazyEvaluate, int depth) : this(new ByteArrayInputStream(input), depth, input.Length, lazyEvaluate, new byte[16]) {
	}

	/// <summary>Create an ASN1InputStream where no DER object will be longer than limit.</summary>
	/// <param name="input">stream containing ASN.1 encoded data.</param>
	/// <param name="limit">maximum size of a DER encoded object.</param>
	public Asn1InputStream(System.IO.Stream input, int limit) : this(Org.BouncyCastle.Sharpen.InputStream.From(input), limit, false) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
	}

	/// <summary>
	/// Create an ASN1InputStream where no DER object will be longer than limit, and constructed
	/// objects such as sequences will be parsed lazily.
	/// </summary>
	/// <param name="input">stream containing ASN.1 encoded data.</param>
	public Asn1InputStream(System.IO.Stream input, bool leaveOpen) : this(Org.BouncyCastle.Sharpen.InputStream.From(input), StreamUtil.FindLimit(Org.BouncyCastle.Sharpen.InputStream.From(input)), leaveOpen) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
	}

	/// <summary>
	/// Create an ASN1InputStream where no DER object will be longer than limit, and constructed
	/// objects such as sequences will be parsed lazily.
	/// </summary>
	/// <param name="input">stream containing ASN.1 encoded data.</param>
	/// <param name="limit">maximum size of a DER encoded object.</param>
	public Asn1InputStream(System.IO.Stream input, int limit, bool leaveOpen) : this(Org.BouncyCastle.Sharpen.InputStream.From(input), StreamUtil.FindDepth(), limit, false, new byte[16]) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		this.leaveOpen = leaveOpen;
	}

	private Asn1InputStream(InputStream input, int depth, int limit, bool lazyEvaluate, byte[] tmp) : base(input) {
		this.depth = depth;
		this.limit = limit;
		this.lazyEvaluate = lazyEvaluate;
		this.tmp = tmp;
	}

	private bool leaveOpen;

	public override void Close() {
		if (!leaveOpen) {
			base.Close();
		}
	}

	private Asn1InputStream CreateSubStream(InputStream sub, int limit, bool lazyEvaluate) {
		return new Asn1InputStream(sub, StreamUtil.DecrementDepth(depth), limit, lazyEvaluate, tmp);
	}

	public virtual int Limit {
		get {
			return limit;
		}
	}

	/// <remarks>Deprecated. No longer used; will be removed</remarks>
	protected virtual int ReadLength() {
		int length = ReadLength(this);
		if (length > 0) {
			StreamUtil.CheckLength(length, limit);
		}
		return length;
	}

	/// <remarks>Deprecated. No longer used; will be removed</remarks>
	protected virtual void ReadFully(byte[] bytes) {
		if (Streams.ReadFully(this, bytes, 0, bytes.Length) != bytes.Length) {
			throw new System.IO.EndOfStreamException("EOF encountered in middle of object");
		}
	}

	/// <summary>build an object given its tag and the number of bytes to construct it from.</summary>
	/// <param name="tag">the full tag details.</param>
	/// <param name="tagNo">the tagNo defined.</param>
	/// <param name="length">the length of the object.</param>
	/// <returns>the resulting primitive.</returns>
	/// <remarks>Throws <c>java.io.IOException</c> on processing exception.</remarks>
	protected virtual Asn1Object BuildObject(int tag, int tagNo, int length) {
		// TODO[asn1] Special-case zero length first?
		StreamUtil.CheckLength(length, limit);
		DefiniteLengthInputStream defIn = new DefiniteLengthInputStream(this, length, length);
		if (0 == (tag & IBerTags.Flags)) {
			return CreatePrimitiveDERObject(tagNo, defIn, tmp);
		}
		int tagClass = tag & IBerTags.Private;
		if (0 != tagClass) {
			bool isConstructed = (tag & IBerTags.Constructed) != 0;
			return ReadTaggedObjectDL(tagClass, tagNo, isConstructed, defIn);
		}
		switch (tagNo) {
		case IBerTags.BitString:
			{
				return BuildConstructedBitString(ReadVector(defIn));
			}
		case IBerTags.OctetString:
			{
				//
				// yes, people actually do this...
				//
				return BuildConstructedOctetString(ReadVector(defIn));
			}
		case IBerTags.Sequence:
			{
				if (defIn.Remaining < 1) {
					return DLFactory.EMPTY_SEQUENCE;
				}
				else if (lazyEvaluate) {
					// Record the remaining depth budget for the captured contents so that forcing the
					// lazy sequence later continues to decrement the nested-construction guard rather
					// than resetting it. decrementDepth throws here for an over-deep SEQUENCE, exactly
					// as the eager path would when descending into its contents.
					return new LazyEncodedSequence(defIn.ToByteArray(), StreamUtil.DecrementDepth(depth));
				}
				else {
					return DLFactory.CreateSequence(ReadVector(defIn));
				}
			}
		case IBerTags.Set:
			return DLFactory.CreateSet(ReadVector(defIn));
		case IBerTags.External:
			return DLFactory.CreateSequence(ReadVector(defIn)).ToASN1External();
		default:
			throw new System.IO.IOException("unknown tag " + tagNo + " encountered");
		}
	}

	public virtual Asn1Object ReadObject() {
		int tag = Read();
		if (tag <= 0) {
			if (tag == 0) {
				throw new System.IO.IOException("unexpected end-of-contents marker");
			}
			return null;
		}
		int tagNo = ReadTagNumber(this, tag);
		int length = ReadLength(this);
		try {
			if (length >= 0) {
				// definite-length
				return BuildObject(tag, tagNo, length);
			}
			return BuildIndefiniteLengthObject(tag, tagNo);
		}
		catch (System.ArgumentException e) {
			throw new Asn1Exception("corrupted stream detected", e);
		}
		catch (System.InvalidOperationException e) {
			throw new Asn1Exception("corrupted stream detected", e);
		}
	}

	private Asn1Object BuildIndefiniteLengthObject(int tag, int tagNo) {
		if (0 == (tag & IBerTags.Constructed)) {
			throw new System.IO.IOException("indefinite-length primitive encoding encountered");
		}
		IndefiniteLengthInputStream indIn = new IndefiniteLengthInputStream(this, limit);
		Asn1StreamParser sp = Asn1StreamParser.CreateSubParser(indIn, depth, limit, tmp);
		int tagClass = tag & IBerTags.Private;
		if (0 != tagClass) {
			return sp.LoadTaggedIL(tagClass, tagNo);
		}
		switch (tagNo) {
		case IBerTags.BitString:
			return BerBitStringParser.Parse(sp);
		case IBerTags.OctetString:
			return BerOctetStringParser.Parse(sp);
		case IBerTags.External:
			// TODO[asn1] BERExternalParser
			return DerExternalParser.Parse(sp);
		case IBerTags.Sequence:
			return BerSequenceParser.Parse(sp);
		case IBerTags.Set:
			return BerSetParser.Parse(sp);
		default:
			throw new System.IO.IOException("unknown BER object encountered");
		}
	}

	internal virtual DerBitString BuildConstructedBitString(Asn1EncodableVector contentsElements) {
		DerBitString[] strings = new DerBitString[contentsElements.Count];
		for (int i = 0; i != strings.Length; i++) {
			Asn1Encodable asn1Obj = contentsElements.Get(i);
			if (asn1Obj is DerBitString) {
				strings[i] = (DerBitString)asn1Obj;
			}
			else {
				throw new Asn1Exception("unknown object encountered in constructed BIT STRING: " + asn1Obj.GetType());
			}
		}
		// TODO Probably ought to be DLBitString
		return new BerBitString(strings);
	}

	internal virtual Asn1OctetString BuildConstructedOctetString(Asn1EncodableVector contentsElements) {
		Asn1OctetString[] strings = new Asn1OctetString[contentsElements.Count];
		for (int i = 0; i != strings.Length; i++) {
			Asn1Encodable asn1Obj = contentsElements.Get(i);
			if (asn1Obj is Asn1OctetString) {
				strings[i] = (Asn1OctetString)asn1Obj;
			}
			else {
				throw new Asn1Exception("unknown object encountered in constructed OCTET STRING: " + asn1Obj.GetType());
			}
		}
		// TODO Probably ought to be DEROctetString (no DLOctetString available)
		return new BerOctetString(strings);
	}

	internal virtual Asn1Object ReadTaggedObjectDL(int tagClass, int tagNo, bool constructed, DefiniteLengthInputStream defIn) {
		if (!constructed) {
			byte[] contentsOctets = defIn.ToByteArray();
			return Asn1TaggedObject.CreatePrimitive(tagClass, tagNo, contentsOctets);
		}
		Asn1EncodableVector contentsElements = ReadVector(defIn);
		return Asn1TaggedObject.CreateConstructedDL(tagClass, tagNo, contentsElements);
	}

	internal virtual Asn1EncodableVector ReadVector() {
		Asn1Object p = ReadObject();
		if (null == p) {
			return new Asn1EncodableVector(0);
		}
		Asn1EncodableVector v = new Asn1EncodableVector();
		do {
			v.Add(p);
		} while ((p = ReadObject()) != null);
		return v;
	}

	internal virtual Asn1EncodableVector ReadVector(DefiniteLengthInputStream defIn) {
		int remaining = defIn.Remaining;
		if (remaining < 1) {
			return new Asn1EncodableVector(0);
		}
		return CreateSubStream(defIn, remaining, lazyEvaluate).ReadVector();
	}

	internal static int ReadTagNumber(InputStream s, int tag) {
		int tagNo = tag & 0x1f;
		//
		// with tagged object tag number is bottom 5 bits, or stored at the start of the content
		//
		if (tagNo == 0x1f) {
			int b = s.Read();
			if (b < 31) {
				if (b < 0) {
					throw new System.IO.EndOfStreamException("EOF found inside tag value.");
				}
				throw new System.IO.IOException("corrupted stream - high tag number < 31 found");
			}
			tagNo = b & 0x7f;
			// X.690-0207 8.1.2.4.2
			// "c) bits 7 to 1 of the first subsequent octet shall not all be zero."
			if (0 == tagNo) {
				throw new System.IO.IOException("corrupted stream - invalid high tag number found");
			}
			while ((b & 0x80) != 0) {
				if ((tagNo >>> 24) != 0) {
					throw new System.IO.IOException("Tag number more than 31 bits");
				}
				tagNo <<= 7;
				b = s.Read();
				if (b < 0) {
					throw new System.IO.EndOfStreamException("EOF found inside tag value.");
				}
				tagNo |= (b & 0x7f);
			}
		}
		return tagNo;
	}

	/// <summary>
	/// Long-capable variant of <c>readLength(InputStream)</c> for the
	/// streaming parser, where definite lengths are traversed or drained
	/// rather than materialized and so may exceed the size of a Java array.
	/// The in-memory paths deliberately keep the 31-bit-bounded variant.
	/// </summary>
	internal static long ReadLongLength(InputStream s) {
		int length = s.Read();
		if (0 == (length >>> 7)) {
			// definite-length short form
			return length;
		}
		if (0x80 == length) {
			// indefinite-length
			return -1;
		}
		if (length < 0) {
			throw new System.IO.EndOfStreamException("EOF found when length expected");
		}
		if (0xFF == length) {
			throw new System.IO.IOException("invalid long form definite-length 0xFF");
		}
		int octetsCount = length & 0x7F;
		int octetsPos = 0;
		long longLength = 0;
		do {
			int octet = s.Read();
			if (octet < 0) {
				throw new System.IO.EndOfStreamException("EOF found reading length");
			}
			if ((longLength >>> 55) != 0) {
				throw new System.IO.IOException("long form definite-length more than 63 bits");
			}
			longLength = (longLength << 8) + octet;
		} while (++octetsPos < octetsCount);
		return longLength;
	}

	internal static int ReadLength(InputStream s) {
		int length = s.Read();
		if (0 == (length >>> 7)) {
			// definite-length short form
			return length;
		}
		if (0x80 == length) {
			// indefinite-length
			return -1;
		}
		if (length < 0) {
			throw new System.IO.EndOfStreamException("EOF found when length expected");
		}
		if (0xFF == length) {
			throw new System.IO.IOException("invalid long form definite-length 0xFF");
		}
		int octetsCount = length & 0x7F;
		int octetsPos = 0;
		length = 0;
		do {
			int octet = s.Read();
			if (octet < 0) {
				throw new System.IO.EndOfStreamException("EOF found reading length");
			}
			if ((length >>> 23) != 0) {
				throw new System.IO.IOException("long form definite-length more than 31 bits");
			}
			length = (length << 8) + octet;
		} while (++octetsPos < octetsCount);
		return length;
	}

	internal static Asn1Object CreatePrimitiveDERObject(int tagNo, DefiniteLengthInputStream defIn, byte[] tmp) {
		/*
		 * TODO[asn1] Lookup the universal type object and get it to parse 'defIn' stream with help of 'tmp' buffer.
		 */
		try {
			switch (tagNo) {
			case IBerTags.BitString:
				return DerBitString.CreatePrimitive(defIn.ToByteArray());
			case IBerTags.BmpString:
				return Asn1bmpString.CreatePrimitive(defIn);
			case IBerTags.Boolean:
				return DerBoolean.CreatePrimitive(defIn);
			case IBerTags.Enumerated:
				return DerEnumerated.CreatePrimitive(defIn);
			case IBerTags.GeneralString:
				return Asn1GeneralString.CreatePrimitive(defIn.ToByteArray());
			case IBerTags.GeneralizedTime:
				return Asn1GeneralizedTime.CreatePrimitive(defIn.ToByteArray());
			case IBerTags.GraphicString:
				return Asn1GraphicString.CreatePrimitive(defIn.ToByteArray());
			case IBerTags.Ia5String:
				return Asn1ia5String.CreatePrimitive(defIn.ToByteArray());
			case IBerTags.Integer:
				return DerInteger.CreatePrimitive(defIn);
			case IBerTags.NULL:
				return Asn1Null.CreatePrimitive(defIn);
			case IBerTags.NumericString:
				return Asn1NumericString.CreatePrimitive(defIn.ToByteArray());
			case IBerTags.ObjectDescriptor:
				return Asn1ObjectDescriptor.CreatePrimitive(defIn.ToByteArray());
			case IBerTags.ObjectIdentifier:
				return DerObjectIdentifier.CreatePrimitive(defIn, tmp);
			case IBerTags.OctetString:
				return Asn1OctetString.CreatePrimitive(defIn.ToByteArray());
			case IBerTags.PrintableString:
				return Asn1PrintableString.CreatePrimitive(defIn.ToByteArray());
			case IBerTags.RelativeOid:
				return Asn1RelativeOid.CreatePrimitive(defIn, tmp);
			case IBerTags.T61String:
				return Asn1t61String.CreatePrimitive(defIn.ToByteArray());
			case IBerTags.UniversalString:
				return Asn1UniversalString.CreatePrimitive(defIn.ToByteArray());
			case IBerTags.UtcTime:
				return Asn1UtcTime.CreatePrimitive(defIn.ToByteArray());
			case IBerTags.Utf8String:
				return Asn1utf8String.CreatePrimitive(defIn.ToByteArray());
			case IBerTags.VideotexString:
				return Asn1VideotexString.CreatePrimitive(defIn.ToByteArray());
			case IBerTags.VisibleString:
				return Asn1VisibleString.CreatePrimitive(defIn.ToByteArray());
			case IBerTags.Time:
			case IBerTags.Date:
			case IBerTags.TimeOfDay:
			case IBerTags.DateTime:
			case IBerTags.Duration:
			case IBerTags.ObjectIdentifierIri:
			case IBerTags.RelativeOidIri:
				throw new System.IO.IOException("unsupported tag " + tagNo + " encountered");
			default:
				throw new System.IO.IOException("unknown tag " + tagNo + " encountered");
			}
		}
		catch (System.ArgumentException e) {
			throw new Asn1Exception(e.Message, e);
		}
		catch (System.InvalidOperationException e) {
			throw new Asn1Exception(e.Message, e);
		}
	}
}
