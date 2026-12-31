namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using Gost3410Parameters = Org.BouncyCastle.Crypto.Parameters.Gost3410Parameters;
using Gost3410ValidationParameters = Org.BouncyCastle.Crypto.Parameters.Gost3410ValidationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>generate suitable parameters for GOST3410.</summary>
public partial class Gost3410ParametersGenerator {
	private int size;

	private int typeproc;

	private SecureRandom init_random;

	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private static readonly BigInteger TWO = BigInteger.ValueOf(2);

	/// <summary>initialise the key generator.</summary>
	/// <param name="size">size of the key</param>
	/// <param name="typeproc">type procedure A,B = 1;  A',B' - else</param>
	/// <param name="random">random byte source.</param>
	public virtual void Init(int size, int typeproc, SecureRandom random) {
		this.size = size;
		this.typeproc = typeproc;
		this.init_random = random;
	}

	//Procedure A
	private int Procedure_A(int x0, int c, BigInteger[] pq, int size) {
		//Verify and perform condition: 0<x<2^16; 0<c<2^16; c - odd.
		while (x0 < 0 || x0 > 65536) {
			x0 = init_random.NextInt() / 32768;
		}
		while ((c < 0 || c > 65536) || (c / 2 == 0)) {
			c = init_random.NextInt() / 32768 + 1;
		}
		BigInteger C = new BigInteger(Integer.ToString(c));
		BigInteger constA16 = new BigInteger("19381");
		//step1
		BigInteger[] y = new BigInteger[1];
		// begin length = 1
		y[0] = new BigInteger(Integer.ToString(x0));
		//step 2
		int[] t = new int[1];
		// t - orders; begin length = 1
		t[0] = size;
		int s = 0;
		for (int i = 0; t[i] >= 17; i++) {
			int[] tmp_t = new int[t.Length + 1];
			// extension array t
			JavaSystem.Arraycopy(t, 0, tmp_t, 0, t.Length);
			t = new int[tmp_t.Length];
			JavaSystem.Arraycopy(tmp_t, 0, t, 0, tmp_t.Length);
			t[i + 1] = t[i] / 2;
			s = i + 1;
		}
		//step3
		BigInteger[] p = new BigInteger[s + 1];
		p[s] = new BigInteger("8003", 16);
		//set min prime number length 16 bit
		int m = s - 1;
		//step4
		for (int i = 0; i < s; i++) {
			int rm = t[m] / 16;
			//step5
			for (; ; ) {
				//step 6
				BigInteger[] tmp_y = new BigInteger[y.Length];
				// extension array y
				JavaSystem.Arraycopy(y, 0, tmp_y, 0, y.Length);
				y = new BigInteger[rm + 1];
				JavaSystem.Arraycopy(tmp_y, 0, y, 0, tmp_y.Length);
				for (int j = 0; j < rm; j++) {
					y[j + 1] = (y[j].Multiply(constA16).Add(C)).Mod(TWO.Pow(16));
				}
				//step 7
				BigInteger Ym = new BigInteger("0");
				for (int j = 0; j < rm; j++) {
					Ym = Ym.Add(y[j].Multiply(TWO.Pow(16 * j)));
				}
				y[0] = y[rm];
				//step 8
				//step 9
				BigInteger N = TWO.Pow(t[m] - 1).Divide(p[m + 1]).Add((TWO.Pow(t[m] - 1).Multiply(Ym)).Divide(p[m + 1].Multiply(TWO.Pow(16 * rm))));
				if (N.Mod(TWO).CompareTo(ONE) == 0) {
					N = N.Add(ONE);
				}
				int k = 0;
				//step 10
				for (; ; ) {
					//step 11
					p[m] = p[m + 1].Multiply(N.Add(BigInteger.ValueOf(k))).Add(ONE);
					if (p[m].CompareTo(TWO.Pow(t[m])) == 1) {
						goto step6_continue;
						//step 12
					}
					//step13
					if ((TWO.ModPow(p[m + 1].Multiply(N.Add(BigInteger.ValueOf(k))), p[m]).CompareTo(ONE) == 0) && (TWO.ModPow(N.Add(BigInteger.ValueOf(k)), p[m]).CompareTo(ONE) != 0)) {
						m -= 1;
						break;
					}
					else {
						k += 2;
						goto step11_continue;
					}
					step11_continue: ;
				}
				if (m >= 0) {
					break;
					//step 14
				}
				else {
					pq[0] = p[0];
					pq[1] = p[1];
					return y[0].IntValue();
					//return for procedure B step 2
				}
				step6_continue: ;
			}
		}
		return y[0].IntValue();
	}

	//Procedure A'
	private long Procedure_Aa(long x0, long c, BigInteger[] pq, int size) {
		//Verify and perform condition: 0<x<2^32; 0<c<2^32; c - odd.
		while (x0 < 0 || x0 > 4294967296L) {
			x0 = init_random.NextInt() * 2L;
		}
		while ((c < 0 || c > 4294967296L) || (c / 2 == 0)) {
			c = init_random.NextInt() * 2L + 1;
		}
		BigInteger C = new BigInteger(Long.ToString(c));
		BigInteger constA32 = new BigInteger("97781173");
		//step1
		BigInteger[] y = new BigInteger[1];
		// begin length = 1
		y[0] = new BigInteger(Long.ToString(x0));
		//step 2
		int[] t = new int[1];
		// t - orders; begin length = 1
		t[0] = size;
		int s = 0;
		for (int i = 0; t[i] >= 33; i++) {
			int[] tmp_t = new int[t.Length + 1];
			// extension array t
			JavaSystem.Arraycopy(t, 0, tmp_t, 0, t.Length);
			t = new int[tmp_t.Length];
			JavaSystem.Arraycopy(tmp_t, 0, t, 0, tmp_t.Length);
			t[i + 1] = t[i] / 2;
			s = i + 1;
		}
		//step3
		BigInteger[] p = new BigInteger[s + 1];
		p[s] = new BigInteger("8000000B", 16);
		//set min prime number length 32 bit
		int m = s - 1;
		//step4
		for (int i = 0; i < s; i++) {
			int rm = t[m] / 32;
			//step5
			for (; ; ) {
				//step 6
				BigInteger[] tmp_y = new BigInteger[y.Length];
				// extension array y
				JavaSystem.Arraycopy(y, 0, tmp_y, 0, y.Length);
				y = new BigInteger[rm + 1];
				JavaSystem.Arraycopy(tmp_y, 0, y, 0, tmp_y.Length);
				for (int j = 0; j < rm; j++) {
					y[j + 1] = (y[j].Multiply(constA32).Add(C)).Mod(TWO.Pow(32));
				}
				//step 7
				BigInteger Ym = new BigInteger("0");
				for (int j = 0; j < rm; j++) {
					Ym = Ym.Add(y[j].Multiply(TWO.Pow(32 * j)));
				}
				y[0] = y[rm];
				//step 8
				//step 9
				BigInteger N = TWO.Pow(t[m] - 1).Divide(p[m + 1]).Add((TWO.Pow(t[m] - 1).Multiply(Ym)).Divide(p[m + 1].Multiply(TWO.Pow(32 * rm))));
				if (N.Mod(TWO).CompareTo(ONE) == 0) {
					N = N.Add(ONE);
				}
				int k = 0;
				//step 10
				for (; ; ) {
					//step 11
					p[m] = p[m + 1].Multiply(N.Add(BigInteger.ValueOf(k))).Add(ONE);
					if (p[m].CompareTo(TWO.Pow(t[m])) == 1) {
						goto step6_continue;
						//step 12
					}
					//step13
					if ((TWO.ModPow(p[m + 1].Multiply(N.Add(BigInteger.ValueOf(k))), p[m]).CompareTo(ONE) == 0) && (TWO.ModPow(N.Add(BigInteger.ValueOf(k)), p[m]).CompareTo(ONE) != 0)) {
						m -= 1;
						break;
					}
					else {
						k += 2;
						goto step11_continue;
					}
					step11_continue: ;
				}
				if (m >= 0) {
					break;
					//step 14
				}
				else {
					pq[0] = p[0];
					pq[1] = p[1];
					return y[0].LongValue();
					//return for procedure B' step 2
				}
				step6_continue: ;
			}
		}
		return y[0].LongValue();
	}

	//Procedure B
	private void Procedure_B(int x0, int c, BigInteger[] pq) {
		//Verify and perform condition: 0<x<2^16; 0<c<2^16; c - odd.
		while (x0 < 0 || x0 > 65536) {
			x0 = init_random.NextInt() / 32768;
		}
		while ((c < 0 || c > 65536) || (c / 2 == 0)) {
			c = init_random.NextInt() / 32768 + 1;
		}
		BigInteger[] qp = new BigInteger[2];
		BigInteger q = null;
		BigInteger Q = null;
		BigInteger p = null;
		BigInteger C = new BigInteger(Integer.ToString(c));
		BigInteger constA16 = new BigInteger("19381");
		//step1
		x0 = Procedure_A(x0, c, qp, 256);
		q = qp[0];
		//step2
		x0 = Procedure_A(x0, c, qp, 512);
		Q = qp[0];
		BigInteger[] y = new BigInteger[65];
		y[0] = new BigInteger(Integer.ToString(x0));
		int tp = 1024;
		for (; ; ) {
			//step 3
			for (int j = 0; j < 64; j++) {
				y[j + 1] = (y[j].Multiply(constA16).Add(C)).Mod(TWO.Pow(16));
			}
			//step 4
			BigInteger Y = new BigInteger("0");
			for (int j = 0; j < 64; j++) {
				Y = Y.Add(y[j].Multiply(TWO.Pow(16 * j)));
			}
			y[0] = y[64];
			//step 5
			//step 6
			BigInteger N = TWO.Pow(tp - 1).Divide(q.Multiply(Q)).Add((TWO.Pow(tp - 1).Multiply(Y)).Divide(q.Multiply(Q).Multiply(TWO.Pow(1024))));
			if (N.Mod(TWO).CompareTo(ONE) == 0) {
				N = N.Add(ONE);
			}
			int k = 0;
			//step 7
			for (; ; ) {
				//step 11
				p = q.Multiply(Q).Multiply(N.Add(BigInteger.ValueOf(k))).Add(ONE);
				if (p.CompareTo(TWO.Pow(tp)) == 1) {
					goto step3_continue;
					//step 9
				}
				//step10
				if ((TWO.ModPow(q.Multiply(Q).Multiply(N.Add(BigInteger.ValueOf(k))), p).CompareTo(ONE) == 0) && (TWO.ModPow(q.Multiply(N.Add(BigInteger.ValueOf(k))), p).CompareTo(ONE) != 0)) {
					pq[0] = p;
					pq[1] = q;
					return;
				}
				else {
					k += 2;
					goto step8_continue;
				}
				step8_continue: ;
			}
			step3_continue: ;
		}
	}

	//Procedure B'
	private void Procedure_Bb(long x0, long c, BigInteger[] pq) {
		//Verify and perform condition: 0<x<2^32; 0<c<2^32; c - odd.
		while (x0 < 0 || x0 > 4294967296L) {
			x0 = init_random.NextInt() * 2L;
		}
		while ((c < 0 || c > 4294967296L) || (c / 2 == 0)) {
			c = init_random.NextInt() * 2L + 1;
		}
		BigInteger[] qp = new BigInteger[2];
		BigInteger q = null;
		BigInteger Q = null;
		BigInteger p = null;
		BigInteger C = new BigInteger(Long.ToString(c));
		BigInteger constA32 = new BigInteger("97781173");
		//step1
		x0 = Procedure_Aa(x0, c, qp, 256);
		q = qp[0];
		//step2
		x0 = Procedure_Aa(x0, c, qp, 512);
		Q = qp[0];
		BigInteger[] y = new BigInteger[33];
		y[0] = new BigInteger(Long.ToString(x0));
		int tp = 1024;
		for (; ; ) {
			//step 3
			for (int j = 0; j < 32; j++) {
				y[j + 1] = (y[j].Multiply(constA32).Add(C)).Mod(TWO.Pow(32));
			}
			//step 4
			BigInteger Y = new BigInteger("0");
			for (int j = 0; j < 32; j++) {
				Y = Y.Add(y[j].Multiply(TWO.Pow(32 * j)));
			}
			y[0] = y[32];
			//step 5
			//step 6
			BigInteger N = TWO.Pow(tp - 1).Divide(q.Multiply(Q)).Add((TWO.Pow(tp - 1).Multiply(Y)).Divide(q.Multiply(Q).Multiply(TWO.Pow(1024))));
			if (N.Mod(TWO).CompareTo(ONE) == 0) {
				N = N.Add(ONE);
			}
			int k = 0;
			//step 7
			for (; ; ) {
				//step 11
				p = q.Multiply(Q).Multiply(N.Add(BigInteger.ValueOf(k))).Add(ONE);
				if (p.CompareTo(TWO.Pow(tp)) == 1) {
					goto step3_continue;
					//step 9
				}
				//step10
				if ((TWO.ModPow(q.Multiply(Q).Multiply(N.Add(BigInteger.ValueOf(k))), p).CompareTo(ONE) == 0) && (TWO.ModPow(q.Multiply(N.Add(BigInteger.ValueOf(k))), p).CompareTo(ONE) != 0)) {
					pq[0] = p;
					pq[1] = q;
					return;
				}
				else {
					k += 2;
					goto step8_continue;
				}
				step8_continue: ;
			}
			step3_continue: ;
		}
	}

	/*
	 * Procedure C
	 * procedure generates the a value from the given p,q,
	 * returning the a value.
	 */
	private BigInteger Procedure_C(BigInteger p, BigInteger q) {
		BigInteger pSub1 = p.Subtract(ONE);
		BigInteger pSub1DivQ = pSub1.Divide(q);
		int length = p.BitLength();
		for (; ; ) {
			BigInteger d = BigIntegers.CreateRandomBigInteger(length, init_random);
			// 1 < d < p-1
			if (d.CompareTo(ONE) > 0 && d.CompareTo(pSub1) < 0) {
				BigInteger a = d.ModPow(pSub1DivQ, p);
				if (a.CompareTo(ONE) != 0) {
					return a;
				}
			}
		}
	}

	/// <summary>
	/// which generates the p , q and a values from the given parameters,
	/// returning the GOST3410Parameters object.
	/// </summary>
	/// <returns>a generated GOST3410 parameters object.</returns>
	public virtual Gost3410Parameters GenerateParameters() {
		BigInteger[] pq = new BigInteger[2];
		BigInteger q = null;
		BigInteger p = null;
		BigInteger a = null;
		int x0;
		int c;
		long x0L;
		long cL;
		if (typeproc == 1) {
			x0 = init_random.NextInt();
			c = init_random.NextInt();
			switch (size) {
			case 512:
				Procedure_A(x0, c, pq, 512);
				break;
			case 1024:
				Procedure_B(x0, c, pq);
				break;
			default:
				throw new System.ArgumentException("Ooops! key size 512 or 1024 bit.");
			}
			p = pq[0];
			q = pq[1];
			a = Procedure_C(p, q);
			//System.out.println("p:"+p.toString(16)+"\n"+"q:"+q.toString(16)+"\n"+"a:"+a.toString(16));
			//System.out.println("p:"+p+"\n"+"q:"+q+"\n"+"a:"+a);
			return new Gost3410Parameters(p, q, a, new Gost3410ValidationParameters(x0, c));
		}
		else {
			x0L = init_random.NextLong();
			cL = init_random.NextLong();
			switch (size) {
			case 512:
				Procedure_Aa(x0L, cL, pq, 512);
				break;
			case 1024:
				Procedure_Bb(x0L, cL, pq);
				break;
			default:
				throw new System.InvalidOperationException("Ooops! key size 512 or 1024 bit.");
			}
			p = pq[0];
			q = pq[1];
			a = Procedure_C(p, q);
			//System.out.println("p:"+p.toString(16)+"\n"+"q:"+q.toString(16)+"\n"+"a:"+a.toString(16));
			//System.out.println("p:"+p+"\n"+"q:"+q+"\n"+"a:"+a);
			return new Gost3410Parameters(p, q, a, new Gost3410ValidationParameters(x0L, cL));
		}
	}
}
