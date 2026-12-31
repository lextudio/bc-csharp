namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;

/// <summary>
/// <code>
/// CMCFailInfo ::= INTEGER {
///     badAlg          (0),
///     badMessageCheck (1),
///     badRequest      (2),
///     badTime         (3),
///     badCertId       (4),
///     unsupportedExt  (5),
///     mustArchiveKeys (6),
///     badIdentity     (7),
///     popRequired     (8),
///     popFailed       (9),
///     noKeyReuse      (10),
///     internalCAError (11),
///     tryLater        (12),
///     authDataFail    (13)
/// }
/// </code>
/// </summary>
public partial class CmcFailInfo : Asn1Encodable {
	public static readonly CmcFailInfo badAlg;

	public static readonly CmcFailInfo badMessageCheck;

	public static readonly CmcFailInfo badRequest;

	public static readonly CmcFailInfo badTime;

	public static readonly CmcFailInfo badCertId;

	public static readonly CmcFailInfo unsupportedExt;

	public static readonly CmcFailInfo mustArchiveKeys;

	public static readonly CmcFailInfo badIdentity;

	public static readonly CmcFailInfo popRequired;

	public static readonly CmcFailInfo popFailed;

	public static readonly CmcFailInfo noKeyReuse;

	public static readonly CmcFailInfo internalCAError;

	public static readonly CmcFailInfo tryLater;

	public static readonly CmcFailInfo authDataFail;

	private static Map<object, object> range;

	private readonly DerInteger value;

	private CmcFailInfo(DerInteger value) {
		this.value = value;
	}

	public static CmcFailInfo GetInstance(object o) {
		if (o is CmcFailInfo) {
			return (CmcFailInfo)o;
		}
		if (o != null) {
			CmcFailInfo status = (CmcFailInfo)range.Get(DerInteger.GetInstance(o));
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

	static CmcFailInfo() {
		badAlg = new CmcFailInfo(DerInteger.ValueOf(0));
		badMessageCheck = new CmcFailInfo(DerInteger.ValueOf(1));
		badRequest = new CmcFailInfo(DerInteger.ValueOf(2));
		badTime = new CmcFailInfo(DerInteger.ValueOf(3));
		badCertId = new CmcFailInfo(DerInteger.ValueOf(4));
		unsupportedExt = new CmcFailInfo(DerInteger.ValueOf(5));
		mustArchiveKeys = new CmcFailInfo(DerInteger.ValueOf(6));
		badIdentity = new CmcFailInfo(DerInteger.ValueOf(7));
		popRequired = new CmcFailInfo(DerInteger.ValueOf(8));
		popFailed = new CmcFailInfo(DerInteger.ValueOf(9));
		noKeyReuse = new CmcFailInfo(DerInteger.ValueOf(10));
		internalCAError = new CmcFailInfo(DerInteger.ValueOf(11));
		tryLater = new CmcFailInfo(DerInteger.ValueOf(12));
		authDataFail = new CmcFailInfo(DerInteger.ValueOf(13));
		range = new HashMap<object, object>();
		{
			range.Put(badAlg.value, badAlg);
			range.Put(badMessageCheck.value, badMessageCheck);
			range.Put(badRequest.value, badRequest);
			range.Put(badTime.value, badTime);
			range.Put(badCertId.value, badCertId);
			range.Put(popRequired.value, popRequired);
			range.Put(unsupportedExt.value, unsupportedExt);
			range.Put(mustArchiveKeys.value, mustArchiveKeys);
			range.Put(badIdentity.value, badIdentity);
			range.Put(popRequired.value, popRequired);
			range.Put(popFailed.value, popFailed);
			range.Put(badCertId.value, badCertId);
			range.Put(popRequired.value, popRequired);
			range.Put(noKeyReuse.value, noKeyReuse);
			range.Put(internalCAError.value, internalCAError);
			range.Put(tryLater.value, tryLater);
			range.Put(authDataFail.value, authDataFail);
		}
	}
}
