namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

/// <summary>
/// An LMS signature (RFC 8554 sec. 5.4). Opaque outside this package: decode one with
/// <see cref="LmsSignature.GetInstance"/> and re-encode it with <see cref="LmsSignature.GetEncoded"/>. An
/// <see cref="HssPrivateKeyParameters"/> carries the chaining signatures
/// of its hierarchy as instances of this class.
/// </summary>
public partial class LmsSignature : IEncodable {
	private readonly int q;

	private readonly LMOtsSignature otsSignature;

	private readonly LMSigParameters parameter;

	private readonly byte[][] y;

	internal LmsSignature(int q, LMOtsSignature otsSignature, LMSigParameters parameter, byte[][] y) {
		this.q = q;
		this.otsSignature = otsSignature;
		this.parameter = parameter;
		this.y = y;
	}

	public static LmsSignature GetInstance(object src) {
		if (src is LmsSignature) {
			return (LmsSignature)src;
		}
		else if (src is System.IO.Stream and not InputStream) {
			return GetInstance(new DataInputStream(InputStream.From((System.IO.Stream)src)));
		}
		else if (src is DataInputStream) {
			int q = ((DataInputStream)src).ReadInt();
			LMOtsSignature otsSignature = LMOtsSignature.GetInstance(src);
			int typeCode = ((DataInputStream)src).ReadInt();
			LMSigParameters type = LMSigParameters.GetParametersForType(typeCode);
			if (type == null) {
				throw new System.IO.IOException("unknown LMS type code: " + typeCode);
			}
			byte[][] path = new byte[type.H][];
			for (int h = 0; h < path.Length; h++) {
				path[h] = new byte[type.M];
				((DataInputStream)src).ReadFully(path[h]);
			}
			return new LmsSignature(q, otsSignature, type, path);
		}
		else if (src is byte[]) {
			InputStream @in = null;
			try {
				@in = new DataInputStream(new ByteArrayInputStream((byte[])src));
				LmsSignature signature = GetInstance(@in);
				if (@in.Available() != 0) {
					// trailing data after the signature would allow a malleable re-encoding
					throw new System.IO.IOException("unexpected data found after LMS signature");
				}
				return signature;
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

	public override bool Equals(object o) {
		if ((object)this == (object)o) {
			return true;
		}
		if (o == null || this.GetType() != o.GetType()) {
			return false;
		}
		LmsSignature that = (LmsSignature)o;
		if (q != that.q) {
			return false;
		}
		if (otsSignature != null ? !otsSignature.Equals(that.otsSignature) : that.otsSignature != null) {
			return false;
		}
		if (parameter != null ? !parameter.Equals(that.parameter) : that.parameter != null) {
			return false;
		}
		return Arrays.DeepEquals(y, that.y);
	}

	public override int GetHashCode() {
		int result = q;
		result = 31 * result + (otsSignature != null ? otsSignature.GetHashCode() : 0);
		result = 31 * result + (parameter != null ? parameter.GetHashCode() : 0);
		result = 31 * result + Arrays.DeepHashCode(y);
		return result;
	}

	public virtual byte[] GetEncoded() {
		return Composer.Compose().U32Str(q).Bytes(otsSignature.GetEncoded()).U32Str(parameter.GetType()).Bytes(y).Build();
	}

	public virtual int Q {
		get {
			return q;
		}
	}

	public virtual LMOtsSignature OtsSignature {
		get {
			return otsSignature;
		}
	}

	internal virtual LMSigParameters GetParameter() {
		return parameter;
	}

	public virtual byte[][] Y {
		get {
			return y;
		}
	}
}
