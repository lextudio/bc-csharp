namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;

public partial class Gost3410ValidationParameters {
	private int x0;

	private int c;

	private long x0L;

	private long cL;

	public Gost3410ValidationParameters(int x0, int c) {
		this.x0 = x0;
		this.c = c;
	}

	public Gost3410ValidationParameters(long x0L, long cL) {
		this.x0L = x0L;
		this.cL = cL;
	}

	public virtual int C {
		get {
			return c;
		}
	}

	public virtual int X0 {
		get {
			return x0;
		}
	}

	public virtual long CL {
		get {
			return cL;
		}
	}

	public virtual long X0L {
		get {
			return x0L;
		}
	}

	public override bool Equals(object o) {
		if (!(o is Gost3410ValidationParameters)) {
			return false;
		}
		Gost3410ValidationParameters other = (Gost3410ValidationParameters)o;
		if (other.c != this.c) {
			return false;
		}
		if (other.x0 != this.x0) {
			return false;
		}
		if (other.cL != this.cL) {
			return false;
		}
		if (other.x0L != this.x0L) {
			return false;
		}
		return true;
	}

	public override int GetHashCode() {
		return x0 ^ c ^ (int)x0L ^ (int)(x0L >> 32) ^ (int)cL ^ (int)(cL >> 32);
	}
}
