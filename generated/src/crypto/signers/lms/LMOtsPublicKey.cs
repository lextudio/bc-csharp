namespace Org.BouncyCastle.Crypto.Signers.Lms;

using Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;
using LMOtsParameters = Org.BouncyCastle.Crypto.Parameters.LMOtsParameters;
using Objects = Org.BouncyCastle.Utilities.Objects;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

internal partial class LMOtsPublicKey : IEncodable {
	private readonly LMOtsParameters parameter;

	private readonly byte[] I;

	private readonly int q;

	private readonly byte[] K;

	public LMOtsPublicKey(LMOtsParameters parameter, byte[] i, int q, byte[] k) {
		this.parameter = parameter;
		this.I = i;
		this.q = q;
		this.K = k;
	}

	public static LMOtsPublicKey GetInstance(object src) {
		if (src is LMOtsPublicKey) {
			return (LMOtsPublicKey)src;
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
			byte[] K = new byte[parameter.GetN()];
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

	public virtual LMOtsParameters GetParameter() {
		return parameter;
	}

	public virtual byte[] GetI() {
		return I;
	}

	public virtual int GetQ() {
		return q;
	}

	public virtual byte[] GetK() {
		return K;
	}

	public override bool Equals(object o) {
		if ((object)this == (object)o) {
			return true;
		}
		if (o == null || this.GetType() != o.GetType()) {
			return false;
		}
		LMOtsPublicKey that = (LMOtsPublicKey)o;
		return q == that.q && Objects.AreEqual(parameter, that.parameter) && Arrays.AreEqual(I, that.I) && Arrays.AreEqual(K, that.K);
	}

	public override int GetHashCode() {
		int result = q;
		result = 31 * result + Objects.HashCode(parameter);
		result = 31 * result + Arrays.HashCode(I);
		result = 31 * result + Arrays.HashCode(K);
		return result;
	}

	public virtual byte[] GetEncoded() {
		return Composer.Compose().U32str(parameter.GetType()).Bytes(I).U32str(q).Bytes(K).Build();
	}

	public virtual LmsContext CreateOtsContext(LMOtsSignature signature) {
		IDigest ctx = DigestUtil.GetDigest(parameter);
		LmsUtils.ByteArray(I, ctx);
		LmsUtils.U32str(q, ctx);
		LmsUtils.U16str(LM_Ots.D_MESG, ctx);
		LmsUtils.ByteArray(signature.GetC(), ctx);
		return new LmsContext(this, signature, ctx);
	}

	public virtual LmsContext CreateOtsContext(LmsSignature signature) {
		IDigest ctx = DigestUtil.GetDigest(parameter);
		LmsUtils.ByteArray(I, ctx);
		LmsUtils.U32str(q, ctx);
		LmsUtils.U16str(LM_Ots.D_MESG, ctx);
		LmsUtils.ByteArray(signature.GetOtsSignature().GetC(), ctx);
		return new LmsContext(this, signature, ctx);
	}
}
