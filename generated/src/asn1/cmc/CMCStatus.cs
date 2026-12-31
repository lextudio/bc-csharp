namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;

/// <summary>
/// <code>
/// CMCStatus ::= INTEGER {
///    success         (0),
///    failed          (2),
///    pending         (3),
///    noSupport       (4),
///    confirmRequired (5),
///    popRequired     (6),
///    partial         (7)
/// }
/// </code>
/// </summary>
public partial class CmcStatus : Asn1Encodable {
	public static readonly CmcStatus success;

	public static readonly CmcStatus failed;

	public static readonly CmcStatus pending;

	public static readonly CmcStatus noSupport;

	public static readonly CmcStatus confirmRequired;

	public static readonly CmcStatus popRequired;

	public static readonly CmcStatus partial;

	private static Map<object, object> range;

	private readonly DerInteger value;

	private CmcStatus(DerInteger value) {
		this.value = value;
	}

	public static CmcStatus GetInstance(object o) {
		if (o is CmcStatus) {
			return (CmcStatus)o;
		}
		if (o != null) {
			CmcStatus status = (CmcStatus)range.Get(DerInteger.GetInstance(o));
			if (status != null) {
				return status;
			}
			throw new System.ArgumentException("unknown object in getInstance(): " + o.GetType().GetName());
		}
		return null;
	}

	public override Asn1Object ToAsn1Object() {
		return value;
	}

	static CmcStatus() {
		success = new CmcStatus(DerInteger.ValueOf(0));
		failed = new CmcStatus(DerInteger.ValueOf(2));
		pending = new CmcStatus(DerInteger.ValueOf(3));
		noSupport = new CmcStatus(DerInteger.ValueOf(4));
		confirmRequired = new CmcStatus(DerInteger.ValueOf(5));
		popRequired = new CmcStatus(DerInteger.ValueOf(6));
		partial = new CmcStatus(DerInteger.ValueOf(7));
		range = new HashMap<object, object>();
		{
			range.Put(success.value, success);
			range.Put(failed.value, failed);
			range.Put(pending.value, pending);
			range.Put(noSupport.value, noSupport);
			range.Put(confirmRequired.value, confirmRequired);
			range.Put(popRequired.value, popRequired);
			range.Put(partial.value, partial);
		}
	}
}
