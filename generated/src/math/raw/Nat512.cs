namespace Org.BouncyCastle.Math.Raw;

using Org.BouncyCastle.Sharpen;

public abstract partial class Nat512 {
	public static void Mul(uint[] x, uint[] y, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] zz_ = ((int[])(object)zz);
		Nat256.Mul((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(zz_));
		Nat256.Mul((uint[])(object)(x_), 8, (uint[])(object)(y_), 8, (uint[])(object)(zz_), 16);
		int c24 = unchecked((int)(Nat256.AddToEachOther((uint[])(object)(zz_), 8, (uint[])(object)(zz_), 16)));
		int c16 = c24 + unchecked((int)(Nat256.AddTo((uint[])(object)(zz_), 0, (uint[])(object)(zz_), 8, unchecked((uint)(0)))));
		c24 += unchecked((int)(Nat256.AddTo((uint[])(object)(zz_), 24, (uint[])(object)(zz_), 16, unchecked((uint)(c16)))));
		int[] dx = ((int[])(object)Nat256.Create());
		int[] dy = ((int[])(object)Nat256.Create());
		bool neg = Nat256.Diff((uint[])(object)(x_), 8, (uint[])(object)(x_), 0, (uint[])(object)(dx), 0) != Nat256.Diff((uint[])(object)(y_), 8, (uint[])(object)(y_), 0, (uint[])(object)(dy), 0);
		int[] tt = ((int[])(object)Nat256.CreateExt());
		Nat256.Mul((uint[])(object)(dx), (uint[])(object)(dy), (uint[])(object)(tt));
		c24 += neg ? unchecked((int)(Nat.AddTo(16, (uint[])(object)(tt), 0, (uint[])(object)(zz_), 8))) : Nat.SubFrom(16, (uint[])(object)(tt), 0, (uint[])(object)(zz_), 8);
		Nat.AddWordAt(32, unchecked((uint)(c24)), (uint[])(object)(zz_), 24);
	}

	public static void Square(uint[] x, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] zz_ = ((int[])(object)zz);
		Nat256.Square((uint[])(object)(x_), (uint[])(object)(zz_));
		Nat256.Square((uint[])(object)(x_), 8, (uint[])(object)(zz_), 16);
		int c24 = unchecked((int)(Nat256.AddToEachOther((uint[])(object)(zz_), 8, (uint[])(object)(zz_), 16)));
		int c16 = c24 + unchecked((int)(Nat256.AddTo((uint[])(object)(zz_), 0, (uint[])(object)(zz_), 8, unchecked((uint)(0)))));
		c24 += unchecked((int)(Nat256.AddTo((uint[])(object)(zz_), 24, (uint[])(object)(zz_), 16, unchecked((uint)(c16)))));
		int[] dx = ((int[])(object)Nat256.Create());
		Nat256.Diff((uint[])(object)(x_), 8, (uint[])(object)(x_), 0, (uint[])(object)(dx), 0);
		int[] tt = ((int[])(object)Nat256.CreateExt());
		Nat256.Square((uint[])(object)(dx), (uint[])(object)(tt));
		c24 += Nat.SubFrom(16, (uint[])(object)(tt), 0, (uint[])(object)(zz_), 8);
		Nat.AddWordAt(32, unchecked((uint)(c24)), (uint[])(object)(zz_), 24);
	}
}
