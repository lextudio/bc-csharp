namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;
using Objects = Org.BouncyCastle.Utilities.Objects;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

public partial class LMOtsPublicKey : IEncodable {
	private readonly LMOtsParameters parameter;

	private readonly byte[] I_;

	private readonly int q;

	private readonly byte[] K_;

	public LMOtsPublicKey(LMOtsParameters parameter, byte[] i, int q, byte[] k) {
		this.parameter = parameter;
		this.I_ = i;
		this.q = q;
		this.K_ = k;
	}

	public static LMOtsPublicKey GetInstance(object src) {
		if (src is LMOtsPublicKey) {
			return (LMOtsPublicKey)src;
		}
		else if (src is System.IO.Stream and not InputStream) {
			return GetInstance(new DataInputStream(InputStream.From((System.IO.Stream)src)));
		}
		else if (src is DataInputStream) {
			int otsType = ((DataInputStream)src).ReadInt();
			LMOtsParameters parameter = LMOtsParameters.GetParametersForType(otsType);
			if (parameter == null) {
				throw new System.IO.IOException("unknown LM-OTS type code: " + otsType);
			}
			byte[] I = new byte[16];
			((DataInputStream)src).ReadFully(I);
			int q = ((DataInputStream)src).ReadInt();
			byte[] K = new byte[parameter.N];
			((DataInputStream)src).ReadFully(K);
			return new LMOtsPublicKey(parameter, I, q, K);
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

	public virtual LMOtsParameters Parameter {
		get {
			return parameter;
		}
	}

	public virtual byte[] I {
		get {
			return I_;
		}
	}

	public virtual int Q {
		get {
			return q;
		}
	}

	public virtual byte[] K {
		get {
			return K_;
		}
	}

	public override bool Equals(object o) {
		if ((object)this == (object)o) {
			return true;
		}
		if (o == null || this.GetType() != o.GetType()) {
			return false;
		}
		LMOtsPublicKey that = (LMOtsPublicKey)o;
		return q == that.q && Objects.AreEqual(parameter, that.parameter) && Arrays.AreEqual(I_, that.I_) && Arrays.AreEqual(K_, that.K_);
	}

	public override int GetHashCode() {
		int result = q;
		result = 31 * result + Objects.HashCode(parameter);
		result = 31 * result + Arrays.HashCode(I_);
		result = 31 * result + Arrays.HashCode(K_);
		return result;
	}

	public virtual byte[] GetEncoded() {
		return Composer.Compose().U32Str(parameter.GetType()).Bytes(I_).U32Str(q).Bytes(K_).Build();
	}

	public virtual LmsContext CreateOtsContext(LMOtsSignature signature) {
		IDigest ctx = DigestUtil.GetDigest(parameter);
		LmsUtilities.ByteArray(I_, ctx);
		LmsUtilities.U32Str(q, ctx);
		LmsUtilities.U16Str(LMOts.D_MESG, ctx);
		LmsUtilities.ByteArray(signature.C, ctx);
		return new LmsContext(this, signature, ctx);
	}

	public virtual LmsContext CreateOtsContext(LmsSignature signature) {
		IDigest ctx = DigestUtil.GetDigest(parameter);
		LmsUtilities.ByteArray(I_, ctx);
		LmsUtilities.U32Str(q, ctx);
		LmsUtilities.U16Str(LMOts.D_MESG, ctx);
		LmsUtilities.ByteArray(signature.OtsSignature.C, ctx);
		return new LmsContext(this, signature, ctx);
	}
}
