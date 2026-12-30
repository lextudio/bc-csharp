namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;

/*
 * PKIStatus ::= INTEGER {
 *          accepted                (0),
 *          -- you got exactly what you asked for
 *          grantedWithMods        (1),
 *          -- you got something like what you asked for; the
 *          -- requester is responsible for ascertaining the differences
 *          rejection              (2),
 *          -- you don't get it, more information elsewhere in the message
 *          waiting                (3),
 *          -- the request body part has not yet been processed; expect to
 *          -- hear more later (note: proper handling of this status
 *          -- response MAY use the polling req/rep PKIMessages specified
 *          -- in Section 5.3.22; alternatively, polling in the underlying
 *          -- transport layer MAY have some utility in this regard)
 *          revocationWarning      (4),
 *          -- this message contains a warning that a revocation is
 *          -- imminent
 *          revocationNotification (5),
 *          -- notification that a revocation has occurred
 *          keyUpdateWarning       (6)
 *          -- update already done for the oldCertId specified in
 *          -- CertReqMsg
 *      }
 */
public partial class PkiStatusEncodable : Asn1Encodable {
	public const int GRANTED = 0;

	public const int GRANTED_WITH_MODS = 1;

	public const int REJECTION = 2;

	public const int WAITING = 3;

	public const int REVOCATION_WARNING = 4;

	public const int REVOCATION_NOTIFICATION = 5;

	public const int KEY_UPDATE_WARNING = 6;

	public static readonly PkiStatusEncodable granted = new PkiStatusEncodable(GRANTED);

	public static readonly PkiStatusEncodable grantedWithMods = new PkiStatusEncodable(GRANTED_WITH_MODS);

	public static readonly PkiStatusEncodable rejection = new PkiStatusEncodable(REJECTION);

	public static readonly PkiStatusEncodable waiting = new PkiStatusEncodable(WAITING);

	public static readonly PkiStatusEncodable revocationWarning = new PkiStatusEncodable(REVOCATION_WARNING);

	public static readonly PkiStatusEncodable revocationNotification = new PkiStatusEncodable(REVOCATION_NOTIFICATION);

	public static readonly PkiStatusEncodable keyUpdateWaiting = new PkiStatusEncodable(KEY_UPDATE_WARNING);

	private readonly DerInteger value;

	private PkiStatusEncodable(int value) : this(DerInteger.ValueOf(value)) {
	}

	private PkiStatusEncodable(DerInteger value) {
		this.value = value;
	}

	public static PkiStatusEncodable GetInstance(object o) {
		if (o is PkiStatusEncodable) {
			return (PkiStatusEncodable)o;
		}
		if (o != null) {
			return new PkiStatusEncodable(DerInteger.GetInstance(o));
		}
		return null;
	}

	public virtual BigInteger Value {
		get {
			return value.Value;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return value;
	}
}
