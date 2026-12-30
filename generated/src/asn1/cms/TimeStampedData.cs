namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1ia5String = Org.BouncyCastle.Asn1.Asn1ia5String;
using BerSequence = Org.BouncyCastle.Asn1.BerSequence;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;

/*
 * <a href="https://tools.ietf.org/html/rfc5544">RFC 5544</a>:
 * Binding Documents with Time-Stamps; TimeStampedData object.
 * <p>
 * <pre>
 * TimeStampedData ::= SEQUENCE {
 *   version              INTEGER { v1(1) },
 *   dataUri              IA5String OPTIONAL,
 *   metaData             MetaData OPTIONAL,
 *   content              OCTET STRING OPTIONAL,
 *   temporalEvidence     Evidence
 * }
 * </pre>
 */
public partial class TimeStampedData : Asn1Encodable {
	private DerInteger version;

	private Asn1ia5String dataUri;

	private global::Org.BouncyCastle.Asn1.Cms.MetaData metaData;

	private Asn1OctetString content;

	private Evidence temporalEvidence;

	public TimeStampedData(Asn1ia5String dataUri, global::Org.BouncyCastle.Asn1.Cms.MetaData metaData, Asn1OctetString content, Evidence temporalEvidence) {
		this.version = DerInteger.One;
		this.dataUri = dataUri;
		this.metaData = metaData;
		this.content = content;
		this.temporalEvidence = temporalEvidence;
	}

	private TimeStampedData(Asn1Sequence seq) {
		this.version = DerInteger.GetInstance(seq.GetObjectAt(0));
		int index = 1;
		if (seq.GetObjectAt(index) is Asn1ia5String) {
			this.dataUri = Asn1ia5String.GetInstance(seq.GetObjectAt(index++));
		}
		if (seq.GetObjectAt(index) is global::Org.BouncyCastle.Asn1.Cms.MetaData || seq.GetObjectAt(index) is Asn1Sequence) {
			this.metaData = global::Org.BouncyCastle.Asn1.Cms.MetaData.GetInstance(seq.GetObjectAt(index++));
		}
		if (seq.GetObjectAt(index) is Asn1OctetString) {
			this.content = Asn1OctetString.GetInstance(seq.GetObjectAt(index++));
		}
		this.temporalEvidence = Evidence.GetInstance(seq.GetObjectAt(index++));
		if (index != seq.Count) {
			throw new System.ArgumentException("unexpected element at position " + index);
		}
	}

	/*
	 * Return a TimeStampedData object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link RecipientKeyIdentifier} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats with TimeStampedData structure inside
	 * </ul>
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static TimeStampedData GetInstance(object obj) {
		if (obj == null || obj is TimeStampedData) {
			return (TimeStampedData)obj;
		}
		return new TimeStampedData(Asn1Sequence.GetInstance(obj));
	}

	/*
	 * @deprecated Use {@link #getDataUriIA5()} instead.
	 */
	public virtual DerIA5String DataUri {
		get {
			return null == dataUri || dataUri is DerIA5String ? (DerIA5String)dataUri : new DerIA5String(dataUri.GetString(), false);
		}
	}

	public virtual Asn1ia5String GetDataUriIA5() {
		return dataUri;
	}

	public virtual global::Org.BouncyCastle.Asn1.Cms.MetaData MetaData {
		get {
			return metaData;
		}
	}

	public virtual Asn1OctetString Content {
		get {
			return content;
		}
	}

	public virtual Evidence TemporalEvidence {
		get {
			return temporalEvidence;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(5);
		v.Add(version);
		if (dataUri != null) {
			v.Add(dataUri);
		}
		if (metaData != null) {
			v.Add(metaData);
		}
		if (content != null) {
			v.Add(content);
		}
		v.Add(temporalEvidence);
		return new BerSequence(v);
	}
}
