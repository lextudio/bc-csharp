namespace Org.BouncyCastle.Crypto.Signers.MLDsa;

using Org.BouncyCastle.Sharpen;

internal partial class PolyVec {
	private readonly Poly[] m_vec;

	internal PolyVec(MLDsaEngine engine, int length) {
		this.m_vec = new Poly[length];
		for (int i = 0; i < length; i++) {
			m_vec[i] = new Poly(engine);
		}
	}

	internal virtual Poly GetVectorIndex(int i) {
		return m_vec[i];
	}

	internal virtual int Length {
		get {
			return m_vec.Length;
		}
	}

	internal virtual void Clear() {
		for (int i = 0; i < m_vec.Length; i++) {
			m_vec[i].Clear();
		}
	}

	internal virtual void UniformBlocks(byte[] rho, int t) {
		for (int i = 0; i < m_vec.Length; ++i) {
			m_vec[i].UniformBlocks(rho, unchecked((ushort)((short)(t + i))));
		}
	}

	public virtual void UniformEta(byte[] seed, ushort nonce) {
		short nonce_ = unchecked((short)(nonce));
		short n = nonce_;
		for (int i = 0; i < m_vec.Length; ++i) {
			m_vec[i].UniformEta(seed, unchecked((ushort)(n++)));
		}
	}

	public virtual void UniformGamma1(byte[] seed, ushort nonce) {
		short nonce_ = unchecked((short)(nonce));
		for (int i = 0; i < m_vec.Length; ++i) {
			m_vec[i].UniformGamma1(seed, unchecked((ushort)((short)(m_vec.Length * nonce_ + i))));
		}
	}

	internal virtual void CopyTo(PolyVec z) {
		for (int i = 0; i < m_vec.Length; i++) {
			m_vec[i].CopyTo(z.m_vec[i]);
		}
	}

	public virtual void PolyVecNtt() {
		for (int i = 0; i < m_vec.Length; ++i) {
			m_vec[i].PolyNtt();
		}
	}

	public virtual void InvNttToMont() {
		for (int i = 0; i < m_vec.Length; ++i) {
			m_vec[i].InvNttToMont();
		}
	}

	public virtual void Reduce() {
		for (int i = 0; i < m_vec.Length; ++i) {
			m_vec[i].Reduce();
		}
	}

	public virtual void ConditionalAddQ() {
		for (int i = 0; i < m_vec.Length; ++i) {
			m_vec[i].ConditionalAddQ();
		}
	}

	public virtual void AddPolyVec(PolyVec b) {
		for (int i = 0; i < m_vec.Length; ++i) {
			m_vec[i].AddPoly(b.m_vec[i]);
		}
	}

	public virtual void Subtract(PolyVec inpVec) {
		for (int i = 0; i < m_vec.Length; ++i) {
			m_vec[i].Subtract(inpVec.m_vec[i]);
		}
	}

	public virtual void PointwisePolyMontgomery(Poly a, PolyVec v) {
		for (int i = 0; i < m_vec.Length; ++i) {
			m_vec[i].PointwiseMontgomery(a, v.m_vec[i]);
		}
	}

	public virtual void Power2Round(PolyVec pv) {
		for (int i = 0; i < m_vec.Length; ++i) {
			m_vec[i].Power2Round(pv.m_vec[i]);
		}
	}

	public virtual void Decompose(PolyVec v) {
		for (int i = 0; i < m_vec.Length; ++i) {
			m_vec[i].Decompose(v.m_vec[i]);
		}
	}

	public virtual int MakeHint(PolyVec v0, PolyVec v1) {
		int s = 0;
		for (int i = 0; i < m_vec.Length; ++i) {
			s += m_vec[i].PolyMakeHint(v0.m_vec[i], v1.m_vec[i]);
		}
		return s;
	}

	public virtual void UseHint(PolyVec u, PolyVec h) {
		for (int i = 0; i < m_vec.Length; ++i) {
			m_vec[i].PolyUseHint(u.m_vec[i], h.m_vec[i]);
		}
	}

	public virtual void ShiftLeft() {
		for (int i = 0; i < m_vec.Length; ++i) {
			m_vec[i].ShiftLeft();
		}
	}

	public virtual void PackW1(MLDsaEngine engine, byte[] r, int rOff) {
		for (int i = 0; i < m_vec.Length; ++i) {
			m_vec[i].PackW1(r, rOff + i * engine.GetDilithiumPolyW1PackedBytes());
		}
	}

	public virtual bool CheckNorm(int bound) {
		for (int i = 0; i < m_vec.Length; ++i) {
			if (m_vec[i].CheckNorm(bound)) {
				return true;
			}
		}
		return false;
	}
}
