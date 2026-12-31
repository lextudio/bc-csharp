namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// A parser for ASN.1 streams which also returns, where possible, parsers for the objects it encounters.
/// </summary>
public partial class Asn1StreamParser {
	internal static Asn1StreamParser CreateSubParser(InputStream sub, int parentDepth, int limit, byte[] tmp) {
		return new Asn1StreamParser(sub, StreamUtil.DecrementDepth(parentDepth), limit, tmp);
	}

	private readonly InputStream _in;

	private readonly int _depth;

	private readonly int _limit;

	private readonly byte[] tmp;

	public Asn1StreamParser(System.IO.Stream @in) : this(Org.BouncyCastle.Sharpen.InputStream.From(@in), StreamUtil.FindLimit(Org.BouncyCastle.Sharpen.InputStream.From(@in))) {
		InputStream in_ = Org.BouncyCastle.Sharpen.InputStream.From(@in);
	}

	public Asn1StreamParser(byte[] encoding) : this(new ByteArrayInputStream(encoding), encoding.Length) {
	}

	public Asn1StreamParser(System.IO.Stream @in, int limit) : this(Org.BouncyCastle.Sharpen.InputStream.From(@in), StreamUtil.FindDepth(), limit, new byte[16]) {
		InputStream in_ = Org.BouncyCastle.Sharpen.InputStream.From(@in);
	}

	private Asn1StreamParser(InputStream @in, int depth, int limit, byte[] tmp) {
		this._in = @in;
		this._depth = depth;
		this._limit = limit;
		this.tmp = tmp;
	}

	public virtual IAsn1Convertible ReadObject() {
		int tagHdr = _in.Read();
		if (tagHdr < 0) {
			return null;
		}
		return ImplParseObject(tagHdr);
	}

	internal virtual IAsn1Convertible ImplParseObject(int tagHdr) {
		//
		// turn off looking for "00" while we resolve the tag
		//
		Set00Check(false);
		int tagNo = Asn1InputStream.ReadTagNumber(_in, tagHdr);
		long length = Asn1InputStream.ReadLongLength(_in);
		if (length < 0) {
			if (0 == (tagHdr & IBerTags.Constructed)) {
				throw new System.IO.IOException("indefinite-length primitive encoding encountered");
			}
			IndefiniteLengthInputStream indIn = new IndefiniteLengthInputStream(_in, _limit);
			Asn1StreamParser sp = CreateSubParser(indIn, _depth, _limit, tmp);
			int tagClass = tagHdr & IBerTags.Private;
			if (0 != tagClass) {
				return new BerTaggedObjectParser(tagClass, tagNo, sp);
			}
			return sp.ParseImplicitConstructedIL(tagNo);
		}
		else {
			// NOTE: Length can exceed the stream limit as long as we are parsing/streaming;
			// the limit only bounds materialization, so the cast below cannot lose magnitude.
			int subLimit = (int)JavaMath.Min(_limit, length);
			DefiniteLengthInputStream defIn = new DefiniteLengthInputStream(_in, length, subLimit);
			if (0 == (tagHdr & IBerTags.Flags)) {
				return ParseImplicitPrimitive(tagNo, defIn);
			}
			Asn1StreamParser sp = CreateSubParser(defIn, _depth, subLimit, tmp);
			int tagClass = tagHdr & IBerTags.Private;
			if (0 != tagClass) {
				bool isConstructed = (tagHdr & IBerTags.Constructed) != 0;
				return new DLTaggedObjectParser(tagClass, tagNo, isConstructed, sp);
			}
			return sp.ParseImplicitConstructedDL(tagNo);
		}
	}

	internal virtual Asn1Object LoadTaggedDL(int tagClass, int tagNo, bool constructed) {
		if (!constructed) {
			byte[] contentsOctets = ((DefiniteLengthInputStream)_in).ToByteArray();
			return Asn1TaggedObject.CreatePrimitive(tagClass, tagNo, contentsOctets);
		}
		Asn1EncodableVector contentsElements = ReadVector();
		return Asn1TaggedObject.CreateConstructedDL(tagClass, tagNo, contentsElements);
	}

	internal virtual Asn1Object LoadTaggedIL(int tagClass, int tagNo) {
		Asn1EncodableVector contentsElements = ReadVector();
		return Asn1TaggedObject.CreateConstructedIL(tagClass, tagNo, contentsElements);
	}

	internal virtual IAsn1Convertible ParseImplicitConstructedDL(int univTagNo) {
		switch (univTagNo) {
		case IBerTags.BitString:
			// TODO[asn1] DLConstructedBitStringParser
			return new BerBitStringParser(this);
		case IBerTags.External:
			// TODO[asn1] DLExternalParser
			return new DerExternalParser(this);
		case IBerTags.OctetString:
			// TODO[asn1] DLConstructedOctetStringParser
			return new BerOctetStringParser(this);
		case IBerTags.Set:
			return new DLSetParser(this);
		case IBerTags.Sequence:
			return new DLSequenceParser(this);
		default:
			// -DM toHexString
			throw new Asn1Exception("unknown DL object encountered: 0x" + Integer.ToHexString(univTagNo));
		}
	}

	internal virtual IAsn1Convertible ParseImplicitConstructedIL(int univTagNo) {
		switch (univTagNo) {
		case IBerTags.BitString:
			return new BerBitStringParser(this);
		case IBerTags.OctetString:
			return new BerOctetStringParser(this);
		case IBerTags.External:
			// TODO[asn1] BERExternalParser
			return new DerExternalParser(this);
		case IBerTags.Sequence:
			return new BerSequenceParser(this);
		case IBerTags.Set:
			return new BerSetParser(this);
		default:
			throw new Asn1Exception("unknown BER object encountered: 0x" + Integer.ToHexString(univTagNo));
		}
	}

	internal virtual IAsn1Convertible ParseImplicitPrimitive(int univTagNo) {
		return ParseImplicitPrimitive(univTagNo, (DefiniteLengthInputStream)_in);
	}

	internal virtual IAsn1Convertible ParseImplicitPrimitive(int univTagNo, DefiniteLengthInputStream defIn) {
		// Some primitive encodings can be handled by parsers too...
		switch (univTagNo) {
		case IBerTags.BitString:
			return new DLBitStringParser(defIn);
		case IBerTags.External:
			throw new Asn1Exception("externals must use constructed encoding (see X.690 8.18)");
		case IBerTags.OctetString:
			return new DerOctetStringParser(defIn);
		case IBerTags.Set:
			throw new Asn1Exception("sequences must use constructed encoding (see X.690 8.9.1/8.10.1)");
		case IBerTags.Sequence:
			throw new Asn1Exception("sets must use constructed encoding (see X.690 8.11.1/8.12.1)");
		}
		StreamUtil.CheckLength(defIn.GetLongRemaining(), (long)defIn.Limit);
		try {
			return Asn1InputStream.CreatePrimitiveDERObject(univTagNo, defIn, tmp);
		}
		catch (System.ArgumentException e) {
			throw new Asn1Exception("corrupted stream detected", e);
		}
	}

	internal virtual IAsn1Convertible ParseObject(int univTagNo) {
		if (univTagNo < 0 || univTagNo > 30) {
			throw new System.ArgumentException("invalid universal tag number: " + univTagNo);
		}
		int tagHdr = _in.Read();
		if (tagHdr < 0) {
			return null;
		}
		if ((tagHdr & ~IBerTags.Constructed) != univTagNo) {
			throw new System.IO.IOException("unexpected identifier encountered: " + tagHdr);
		}
		return ImplParseObject(tagHdr);
	}

	internal virtual IAsn1TaggedObjectParser ParseTaggedObject() {
		int tagHdr = _in.Read();
		if (tagHdr < 0) {
			return null;
		}
		int tagClass = tagHdr & IBerTags.Private;
		if (0 == tagClass) {
			throw new Asn1Exception("no tagged object found");
		}
		return (IAsn1TaggedObjectParser)ImplParseObject(tagHdr);
	}

	// TODO[asn1] Prefer 'loadVector'
	internal virtual Asn1EncodableVector ReadVector() {
		int tagHdr = _in.Read();
		if (tagHdr < 0) {
			return new Asn1EncodableVector(0);
		}
		Asn1EncodableVector v = new Asn1EncodableVector();
		do {
			IAsn1Convertible obj = ImplParseObject(tagHdr);
			if (obj is IInMemoryRepresentable) {
				v.Add(((IInMemoryRepresentable)obj).GetLoadedObject());
			}
			else {
				v.Add(obj.ToAsn1Object());
			}
		} while ((tagHdr = _in.Read()) >= 0);
		return v;
	}

	private void Set00Check(bool enabled) {
		if (_in is IndefiniteLengthInputStream) {
			((IndefiniteLengthInputStream)_in).SetEofOn00(enabled);
		}
	}
}
