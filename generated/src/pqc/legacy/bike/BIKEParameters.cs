namespace Org.BouncyCastle.Pqc.Crypto.Bike;

using Org.BouncyCastle.Sharpen;
using IKemParameters = Org.BouncyCastle.Pqc.Crypto.IKemParameters;

public partial class BikeParameters : IKemParameters {
	// 128 bits security
	public static readonly BikeParameters bike128 = new BikeParameters("bike128", 12323, 142, 134, 256, 5, 3, 128);

	// 192 bits security
	public static readonly BikeParameters bike192 = new BikeParameters("bike192", 24659, 206, 199, 256, 5, 3, 192);

	// 256 bits security
	public static readonly BikeParameters bike256 = new BikeParameters("bike256", 40973, 274, 264, 256, 5, 3, 256);

	private string name;

	private int r;

	private int w;

	private int t;

	private int l;

	private int nbIter;

	private int tau;

	private readonly int defaultKeySize;

	private BikeEngine bikeEngine;

	private BikeParameters(string name, int r, int w, int t, int l, int nbIter, int tau, int defaultKeySize) {
		this.name = name;
		this.r = r;
		this.w = w;
		this.t = t;
		this.l = l;
		this.nbIter = nbIter;
		this.tau = tau;
		this.defaultKeySize = defaultKeySize;
		this.bikeEngine = new BikeEngine(r, w, t, l, nbIter, tau);
	}

	public virtual int R {
		get {
			return r;
		}
	}

	public virtual int RByte {
		get {
			return (r + 7) / 8;
		}
	}

	public virtual int LByte {
		get {
			return l / 8;
		}
	}

	public virtual int W {
		get {
			return w;
		}
	}

	public virtual int T {
		get {
			return t;
		}
	}

	public virtual int L {
		get {
			return l;
		}
	}

	public virtual int NbIter {
		get {
			return nbIter;
		}
	}

	public virtual int Tau {
		get {
			return tau;
		}
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	public virtual int SessionKeySize {
		get {
			return defaultKeySize;
		}
	}

	internal virtual BikeEngine GetEngine() {
		return bikeEngine;
	}
}
