namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1OctetStringParser = Org.BouncyCastle.Asn1.Asn1OctetStringParser;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1SequenceParser = Org.BouncyCastle.Asn1.Asn1SequenceParser;
using Asn1ia5String = Org.BouncyCastle.Asn1.Asn1ia5String;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using IAsn1Convertible = Org.BouncyCastle.Asn1.IAsn1Convertible;
using IInMemoryRepresentable = Org.BouncyCastle.Asn1.IInMemoryRepresentable;

/*
 * Parser for <a href="https://tools.ietf.org/html/rfc5544">RFC 5544</a>:
 * {@link TimeStampedData} object.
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
public partial class TimeStampedDataParser {
	private DerInteger version;

	private Asn1ia5String dataUri;

	private global::Org.BouncyCastle.Asn1.Cms.MetaData metaData;

	private Asn1OctetStringParser content;

	private Evidence temporalEvidence;

	private Asn1SequenceParser parser;

	private TimeStampedDataParser(Asn1SequenceParser parser) {
		this.parser = parser;
		this.version = DerInteger.GetInstance(parser.ReadObject());
		IAsn1Convertible obj = parser.ReadObject();
		if (obj is Asn1ia5String) {
			this.dataUri = Asn1ia5String.GetInstance(obj);
			obj = parser.ReadObject();
		}
		if (obj is global::Org.BouncyCastle.Asn1.Cms.MetaData || obj is Asn1SequenceParser) {
			this.metaData = global::Org.BouncyCastle.Asn1.Cms.MetaData.GetInstance(obj is Asn1SequenceParser ? ((Asn1SequenceParser)obj).GetLoadedObject() : obj.ToAsn1Object());
			obj = parser.ReadObject();
		}
		if (obj is Asn1OctetStringParser) {
			this.content = (Asn1OctetStringParser)obj;
		}
	}

	public static TimeStampedDataParser GetInstance(object obj) {
		if (obj is Asn1Sequence) {
			return new TimeStampedDataParser(((Asn1Sequence)obj).Parser);
		}
		if (obj is Asn1SequenceParser) {
			return new TimeStampedDataParser((Asn1SequenceParser)obj);
		}
		return null;
	}

	public virtual int GetVersion() {
		return version.Value.IntValue();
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

	public virtual Asn1OctetStringParser Content {
		get {
			return content;
		}
	}

	public virtual Evidence GetTemporalEvidence() {
		if (temporalEvidence == null) {
			IAsn1Convertible obj = parser.ReadObject();
			if (obj != null) {
				temporalEvidence = Evidence.GetInstance(obj is IInMemoryRepresentable ? ((IInMemoryRepresentable)obj).GetLoadedObject() : obj.ToAsn1Object());
			}
		}
		return temporalEvidence;
	}
}
