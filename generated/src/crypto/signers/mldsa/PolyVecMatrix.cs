namespace Org.BouncyCastle.Crypto.Signers.MLDsa;

using Org.BouncyCastle.Sharpen;

internal partial class PolyVecMatrix {
	private readonly PolyVec[] m_matrix;

	/// <summary>Matrix of K rows, each row a PolyVec of length L.</summary>
	/// <param name="engine">source engine for the matrix to be used by.</param>
	internal PolyVecMatrix(MLDsaEngine engine) {
		int K = engine.GetDilithiumK();
		int L = engine.GetDilithiumL();
		this.m_matrix = new PolyVec[K];
		for (int i = 0; i < K; i++) {
			m_matrix[i] = new PolyVec(engine, L);
		}
	}

	public virtual void PointwiseMontgomery(PolyVec t, PolyVec v) {
		for (int i = 0; i < m_matrix.Length; ++i) {
			t.GetVectorIndex(i).PointwiseAccountMontgomery(m_matrix[i], v);
		}
	}

	public virtual void ExpandMatrix(byte[] rho) {
		for (int i = 0; i < m_matrix.Length; ++i) {
			m_matrix[i].UniformBlocks(rho, i << 8);
		}
	}
}
