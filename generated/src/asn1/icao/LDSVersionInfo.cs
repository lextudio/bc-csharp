namespace Org.BouncyCastle.Asn1.Icao;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1PrintableString = Org.BouncyCastle.Asn1.Asn1PrintableString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerPrintableString = Org.BouncyCastle.Asn1.DerPrintableString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class LdsVersionInfo : Asn1Encodable {
	private Asn1PrintableString ldsVersion;

	private Asn1PrintableString unicodeVersion;

	public LdsVersionInfo(string ldsVersion, string unicodeVersion) {
		this.ldsVersion = new DerPrintableString(ldsVersion);
		this.unicodeVersion = new DerPrintableString(unicodeVersion);
	}

	private LdsVersionInfo(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("sequence wrong size for LDSVersionInfo");
		}
		this.ldsVersion = Asn1PrintableString.GetInstance(seq.GetObjectAt(0));
		this.unicodeVersion = Asn1PrintableString.GetInstance(seq.GetObjectAt(1));
	}

	public static LdsVersionInfo GetInstance(object obj) {
		if (obj is LdsVersionInfo) {
			return (LdsVersionInfo)obj;
		}
		else if (obj != null) {
			return new LdsVersionInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual string LdsVersion {
		get {
			return ldsVersion.String;
		}
	}

	public virtual string UnicodeVersion {
		get {
			return unicodeVersion.String;
		}
	}

	/// <summary>
	/// <code>
	/// LDSVersionInfo ::= SEQUENCE {
	///    ldsVersion PRINTABLE STRING
	///    unicodeVersion PRINTABLE STRING
	///  }
	/// </code>
	/// </summary>
	/// <returns>an ASN.1 primitive composition of this LDSVersionInfo.</returns>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(ldsVersion, unicodeVersion);
	}
}
