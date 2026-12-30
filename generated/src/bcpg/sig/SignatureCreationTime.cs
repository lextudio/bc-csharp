namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;

/*
 * Signature Subpacket containing the time at which the signature was created.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.4">
 *     RFC4880 - Signature Creation Time</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-signature-creation-time">
 *     RFC9580 - Signature Creation Time</a>
 */
public partial class SignatureCreationTime : SignatureSubpacket {
	/*
	 * @deprecated Will be removed
	 */
	protected static byte[] TimeToBytes(System.DateTime date) {
		Date date_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(date);
		long t = date_.GetTime() / 1000;
		return Utilities.TimeToBytes(t);
	}

	public SignatureCreationTime(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.CREATION_TIME), critical, isLongLength, Utilities.CheckTimeData(data)) {
	}

	public SignatureCreationTime(bool critical, System.DateTime date) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.CREATION_TIME), critical, false, TimeToBytes(Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(Org.BouncyCastle.Sharpen.NetTypes.ToDate(date)))) {
		Date date_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(date);
	}

	public SignatureCreationTime(Date date) : this(true, Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(date)) {
	}

	public virtual System.DateTime GetTime() {
		long time = Utilities.TimeFromBytes(data);
		return Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(new Date(time * 1000));
	}
}
