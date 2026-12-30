namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1ia5String = Org.BouncyCastle.Asn1.Asn1ia5String;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using DerBoolean = Org.BouncyCastle.Asn1.DerBoolean;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerUtf8String = Org.BouncyCastle.Asn1.DerUtf8String;

/*
 * <a href="https://tools.ietf.org/html/rfc5544">RFC 5544</a>:
 * Binding Documents with Time-Stamps; MetaData object.
 * <p>
 * <pre>
 * MetaData ::= SEQUENCE {
 *   hashProtected        BOOLEAN,
 *   fileName             UTF8String OPTIONAL,
 *   mediaType            IA5String OPTIONAL,
 *   otherMetaData        Attributes OPTIONAL
 * }
 * </pre>
 */
public partial class MetaData : Asn1Encodable {
	private DerBoolean hashProtected;

	private Asn1utf8String fileName;

	private Asn1ia5String mediaType;

	private Attributes otherMetaData;

	public MetaData(DerBoolean hashProtected, Asn1utf8String fileName, Asn1ia5String mediaType, Attributes otherMetaData) {
		this.hashProtected = hashProtected;
		this.fileName = fileName;
		this.mediaType = mediaType;
		this.otherMetaData = otherMetaData;
	}

	private MetaData(Asn1Sequence seq) {
		int count = seq.Count;
		if (count < 1 || count > 4) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		this.hashProtected = DerBoolean.GetInstance(seq.GetObjectAt(0));
		int index = 1;
		if (index < seq.Count && seq.GetObjectAt(index) is Asn1utf8String) {
			this.fileName = Asn1utf8String.GetInstance(seq.GetObjectAt(index++));
		}
		if (index < seq.Count && seq.GetObjectAt(index) is Asn1ia5String) {
			this.mediaType = Asn1ia5String.GetInstance(seq.GetObjectAt(index++));
		}
		if (index < seq.Count) {
			this.otherMetaData = Attributes.GetInstance(seq.GetObjectAt(index++));
		}
		if (index != seq.Count) {
			throw new System.ArgumentException("unexpected element at position " + index);
		}
	}

	/*
	 * Return a MetaData object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link MetaData} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats with MetaData structure inside
	 * </ul>
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static MetaData GetInstance(object obj) {
		if (obj is MetaData) {
			return (MetaData)obj;
		}
		else if (obj != null) {
			return new MetaData(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(hashProtected);
		if (fileName != null) {
			v.Add(fileName);
		}
		if (mediaType != null) {
			v.Add(mediaType);
		}
		if (otherMetaData != null) {
			v.Add(otherMetaData);
		}
		return new DerSequence(v);
	}

	public virtual bool IsHashProtected {
		get {
			return hashProtected.IsTrue;
		}
	}

	/*
	 * @deprecated Use {@link #getFileNameUTF8()} instead.
	 */
	public virtual DerUtf8String FileName {
		get {
			return null == fileName || fileName is DerUtf8String ? (DerUtf8String)fileName : new DerUtf8String(fileName.GetString());
		}
	}

	public virtual Asn1utf8String GetFileNameUTF8() {
		return this.fileName;
	}

	/*
	 * @deprecated Use {@link #getMediaTypeIA5()} instead.
	 */
	public virtual DerIA5String MediaType {
		get {
			return null == mediaType || mediaType is DerIA5String ? (DerIA5String)mediaType : new DerIA5String(mediaType.GetString(), false);
		}
	}

	public virtual Asn1ia5String GetMediaTypeIA5() {
		return this.mediaType;
	}

	public virtual Attributes OtherMetaData {
		get {
			return otherMetaData;
		}
	}
}
