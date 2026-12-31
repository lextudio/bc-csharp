namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>Basic type for a PGP Signature sub-packet.</summary>
public partial class SignatureSubpacket {
	internal int type;

	internal bool critical;

	internal bool isLongLength;

	protected byte[] data;

	protected internal SignatureSubpacket(global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag type, bool critical, bool isLongLength, byte[] data) {
		int type_ = ((int)type);
		this.type = type_;
		this.critical = critical;
		this.isLongLength = isLongLength;
		this.data = data;
	}

	public virtual int GetType() {
		return type;
	}

	public virtual bool IsCritical {
		get {
			return critical;
		}
	}

	public virtual bool IsLongLength {
		get {
			return isLongLength;
		}
	}

	/// <summary>return the generic data making up the packet.</summary>
	public virtual byte[] GetData() {
		return data;
	}

	public virtual void Encode(System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		int bodyLen = data.Length + 1;
		if (isLongLength) {
			out_.Write(0xff);
			StreamUtilities.WriteBodyLen(out_, bodyLen);
		}
		else {
			StreamUtilities.WriteNewPacketLength(out_, bodyLen);
		}
		if (critical) {
			out_.Write(0x80 | type);
		}
		else {
			out_.Write(type);
		}
		out_.Write(data);
	}

	public override int GetHashCode() {
		return (this.critical ? 1 : 0) + 7 * this.type + 49 * Arrays.HashCode(data);
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (other is SignatureSubpacket) {
			SignatureSubpacket ot = (SignatureSubpacket)other;
			if (this.type == ot.type && this.critical == ot.critical) {
				return Arrays.AreEqual(this.data, ot.data);
			}
		}
		return false;
	}
}
