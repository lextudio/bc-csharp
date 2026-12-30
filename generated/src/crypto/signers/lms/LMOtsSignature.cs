namespace Org.BouncyCastle.Crypto.Signers.Lms;

using Sharpen;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;
using LMOtsParameters = Org.BouncyCastle.Crypto.Parameters.LMOtsParameters;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

internal partial class LMOtsSignature : IEncodable {
	private readonly LMOtsParameters type;

	private readonly byte[] C;

	private readonly byte[] y;

	public LMOtsSignature(LMOtsParameters type, byte[] c, byte[] y) {
		this.type = type;
		C = c;
		this.y = y;
	}

	public static LMOtsSignature GetInstance(object src) {
		if (src is LMOtsSignature) {
			return (LMOtsSignature)src;
		}
		else if (src is DataInputStream) {
			int typeCode = ((DataInputStream)src).ReadInt();
			LMOtsParameters type = LMOtsParameters.GetParametersForType(typeCode);
			if (type == null) {
				throw new System.IO.IOException("unknown LM-OTS type code: " + typeCode);
			}
			byte[] C = new byte[type.GetN()];
			((DataInputStream)src).ReadFully(C);
			byte[] sig = new byte[type.GetP() * type.GetN()];
			((DataInputStream)src).ReadFully(sig);
			return new LMOtsSignature(type, C, sig);
		}
		else if (src is byte[]) {
			InputStream @in = null;
			try {
				@in = new DataInputStream(new ByteArrayInputStream((byte[])src));
				return GetInstance(@in);
			}
			finally {
				if (@in != null) {
					@in.Close();
				}
			}
		}
		else if (src is InputStream) {
			return GetInstance(Streams.ReadAll((InputStream)src));
		}
		throw new System.ArgumentException("cannot parse " + src);
	}

	public virtual LMOtsParameters GetType() {
		return type;
	}

	public virtual byte[] GetC() {
		return C;
	}

	public virtual byte[] GetY() {
		return y;
	}

	public override bool Equals(object o) {
		if ((object)this == (object)o) {
			return true;
		}
		if (o == null || ((object)this).GetType() != o.GetType()) {
			return false;
		}
		LMOtsSignature that = (LMOtsSignature)o;
		if (type != null ? !type.Equals(that.type) : that.type != null) {
			return false;
		}
		if (!Arrays.Equals(C, that.C)) {
			return false;
		}
		return Arrays.Equals(y, that.y);
	}

	public override int GetHashCode() {
		int result = type != null ? type.GetHashCode() : 0;
		result = 31 * result + Arrays.HashCode(C);
		result = 31 * result + Arrays.HashCode(y);
		return result;
	}

	public virtual byte[] GetEncoded() {
		return Composer.Compose().U32str(type.GetType()).Bytes(C).Bytes(y).Build();
	}
}
