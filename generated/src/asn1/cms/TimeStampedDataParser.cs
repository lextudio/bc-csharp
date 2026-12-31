namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using IAsn1OctetStringParser = Org.BouncyCastle.Asn1.IAsn1OctetStringParser;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using IAsn1SequenceParser = Org.BouncyCastle.Asn1.IAsn1SequenceParser;
using Asn1ia5String = Org.BouncyCastle.Asn1.Asn1ia5String;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using IAsn1Convertible = Org.BouncyCastle.Asn1.IAsn1Convertible;
using IInMemoryRepresentable = Org.BouncyCastle.Asn1.IInMemoryRepresentable;

/// <summary>
/// Parser for <see href="https://tools.ietf.org/html/rfc5544">RFC 5544</see>:
/// <see cref="TimeStampedData"/> object.
/// </summary>
/// <remarks>
/// <code>
/// TimeStampedData ::= SEQUENCE {
///   version              INTEGER { v1(1) },
///   dataUri              IA5String OPTIONAL,
///   metaData             MetaData OPTIONAL,
///   content              OCTET STRING OPTIONAL,
///   temporalEvidence     Evidence
/// }
/// </code>
/// </remarks>
public partial class TimeStampedDataParser {
	private DerInteger version;

	private Asn1ia5String dataUri;

	private global::Org.BouncyCastle.Asn1.Cms.MetaData metaData;

	private IAsn1OctetStringParser content;

	private Evidence temporalEvidence;

	private IAsn1SequenceParser parser;

	private TimeStampedDataParser(IAsn1SequenceParser parser) {
		this.parser = parser;
		this.version = DerInteger.GetInstance(parser.ReadObject());
		IAsn1Convertible obj = parser.ReadObject();
		if (obj is Asn1ia5String) {
			this.dataUri = Asn1ia5String.GetInstance(obj);
			obj = parser.ReadObject();
		}
		if (obj is global::Org.BouncyCastle.Asn1.Cms.MetaData || obj is IAsn1SequenceParser) {
			this.metaData = global::Org.BouncyCastle.Asn1.Cms.MetaData.GetInstance(obj is IAsn1SequenceParser ? ((IAsn1SequenceParser)obj).GetLoadedObject() : obj.ToAsn1Object());
			obj = parser.ReadObject();
		}
		if (obj is IAsn1OctetStringParser) {
			this.content = (IAsn1OctetStringParser)obj;
		}
	}

	public static TimeStampedDataParser GetInstance(object obj) {
		if (obj is Asn1Sequence) {
			return new TimeStampedDataParser(((Asn1Sequence)obj).Parser);
		}
		if (obj is IAsn1SequenceParser) {
			return new TimeStampedDataParser((IAsn1SequenceParser)obj);
		}
		return null;
	}

	public virtual int Version {
		get {
			return version.Value.IntValue();
		}
	}

	/// <remarks>Deprecated. Use <see cref="TimeStampedDataParser.DataUriIA5"/> instead.</remarks>
	public virtual DerIA5String DataUri {
		get {
			return null == dataUri || dataUri is DerIA5String ? (DerIA5String)dataUri : new DerIA5String(dataUri.String, false);
		}
	}

	public virtual Asn1ia5String DataUriIA5 {
		get {
			return dataUri;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Cms.MetaData MetaData {
		get {
			return metaData;
		}
	}

	public virtual IAsn1OctetStringParser Content {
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
