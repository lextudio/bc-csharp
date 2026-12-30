namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Org.BouncyCastle.Sharpen;

public partial class KMatricesWithPointer : KMatrices {
	private int matrixPointer;

	public KMatricesWithPointer(KMatrices m) : base(m.GetNmatrices(), m.GetRows(), m.GetColumns(), (uint[])(object)(((int[])(object)m.GetData()))) {
		this.matrixPointer = 0;
	}

	public virtual int GetMatrixPointer() {
		return matrixPointer;
	}

	public virtual void SetMatrixPointer(int matrixPointer) {
		this.matrixPointer = matrixPointer;
	}
}
