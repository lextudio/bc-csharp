namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
///      ErrorMsgContent ::= SEQUENCE {
///          pKIStatusInfo          PKIStatusInfo,
///          errorCode              INTEGER           OPTIONAL,
///          -- implementation-specific error codes
///          errorDetails           PKIFreeText       OPTIONAL
///          -- implementation-specific error details
///      }
/// </code>
/// </summary>
public partial class ErrorMsgContent : Asn1Encodable {
	private readonly global::Org.BouncyCastle.Asn1.Cmp.PkiStatusInfo pkiStatusInfo;

	private DerInteger errorCode;

	private PkiFreeText errorDetails;

	private ErrorMsgContent(Asn1Sequence seq) {
		Enumeration<object> en = seq.Objects;
		pkiStatusInfo = global::Org.BouncyCastle.Asn1.Cmp.PkiStatusInfo.GetInstance(en.NextElement());
		// errorCode INTEGER OPTIONAL, then errorDetails PKIFreeText OPTIONAL
		object o = en.HasMoreElements() ? en.NextElement() : null;
		if (o is DerInteger) {
			errorCode = DerInteger.GetInstance(o);
			o = en.HasMoreElements() ? en.NextElement() : null;
		}
		if (o != null) {
			errorDetails = PkiFreeText.GetInstance(o);
		}
		if (en.HasMoreElements()) {
			throw new System.ArgumentException("unexpected element after errorDetails");
		}
	}

	public ErrorMsgContent(global::Org.BouncyCastle.Asn1.Cmp.PkiStatusInfo pkiStatusInfo) : this(pkiStatusInfo, null, null) {
	}

	public ErrorMsgContent(global::Org.BouncyCastle.Asn1.Cmp.PkiStatusInfo pkiStatusInfo, DerInteger errorCode, PkiFreeText errorDetails) {
		if (pkiStatusInfo == null) {
			throw new System.ArgumentException("'pkiStatusInfo' cannot be null");
		}
		this.pkiStatusInfo = pkiStatusInfo;
		this.errorCode = errorCode;
		this.errorDetails = errorDetails;
	}

	public static ErrorMsgContent GetInstance(object o) {
		if (o is ErrorMsgContent) {
			return (ErrorMsgContent)o;
		}
		if (o != null) {
			return new ErrorMsgContent(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual global::Org.BouncyCastle.Asn1.Cmp.PkiStatusInfo PkiStatusInfo {
		get {
			return pkiStatusInfo;
		}
	}

	public virtual DerInteger ErrorCode {
		get {
			return errorCode;
		}
	}

	public virtual PkiFreeText ErrorDetails {
		get {
			return errorDetails;
		}
	}

	/// <summary>
	/// <code>
	/// ErrorMsgContent ::= SEQUENCE {
	///                        pKIStatusInfo          PKIStatusInfo,
	///                        errorCode              INTEGER           OPTIONAL,
	///                        -- implementation-specific error codes
	///                        errorDetails           PKIFreeText       OPTIONAL
	///                        -- implementation-specific error details
	/// }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(pkiStatusInfo);
		AddOptional(v, errorCode);
		AddOptional(v, errorDetails);
		return new DerSequence(v);
	}

	private void AddOptional(Asn1EncodableVector v, Asn1Encodable obj) {
		if (obj != null) {
			v.Add(obj);
		}
	}
}
