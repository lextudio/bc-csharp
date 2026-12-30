namespace Org.BouncyCastle.Pqc.Crypto.Falcon;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

internal partial class FalconKeyGen {
	//    FPREngine fpr;
	//FalconSmallPrimeList primes;
	//FalconFFT fft;
	//    FalconCodec codec;
	//    FalconVrfy vrfy;
	internal FalconKeyGen() {
		//        this.fpr = new FPREngine();
		//this.primes = new FalconSmallPrimeList();
		//this.fft = new FalconFFT();
		//        this.codec = new FalconCodec();
		//        this.vrfy = new FalconVrfy();
	}

	private static int Mkn(int logn) {
		return 1 << logn;
	}

	/*
	 * Reduce a small signed integer modulo a small prime. The source
	 * value x MUST be such that -p < x < p.
	 */
	private static uint ModPSet(int x, uint p) {
		int p_ = unchecked((int)(p));
		int w = x;
		w += p_ & -(w >>> 31);
		return unchecked((uint)(w));
	}

	/*
	 * Normalize a modular integer around 0.
	 */
	private static int ModPNorm(uint x, uint p) {
		int x_ = unchecked((int)(x));
		int p_ = unchecked((int)(p));
		return (x_ - (p_ & (((x_ - ((p_ + 1) >>> 1)) >>> 31) - 1)));
	}

	/*
	 * Compute -1/p mod 2^31. This works for all odd integers p that fit
	 * on 31 bits.
	 */
	private static int Modp_ninv31(int p) {
		int y = 2 - p;
		y *= 2 - p * y;
		y *= 2 - p * y;
		y *= 2 - p * y;
		y *= 2 - p * y;
		return 0x7FFFFFFF & -y;
	}

	/*
	 * Compute R = 2^31 mod p.
	 */
	private static uint ModPR(uint p) {
		int p_ = unchecked((int)(p));
		/*
		 * Since 2^30 < p < 2^31, we know that 2^31 mod p is simply
		 * 2^31 - p.
		 */
		return unchecked((uint)((1 << 31) - p_));
	}

	/*
	 * Addition modulo p.
	 */
	private static uint ModPAdd(uint a, uint b, uint p) {
		int a_ = unchecked((int)(a));
		int b_ = unchecked((int)(b));
		int p_ = unchecked((int)(p));
		int d = a_ + b_ - p_;
		d += p_ & -(d >>> 31);
		return unchecked((uint)(d));
	}

	/*
	 * Subtraction modulo p.
	 */
	private static uint ModPSub(uint a, uint b, uint p) {
		int a_ = unchecked((int)(a));
		int b_ = unchecked((int)(b));
		int p_ = unchecked((int)(p));
		int d = a_ - b_;
		d += p_ & -(d >>> 31);
		return unchecked((uint)(d));
	}

	/*
	 * Montgomery multiplication modulo p. The 'p0i' value is -1/p mod 2^31.
	 * It is required that p is an odd integer.
	 */
	private static uint ModPMontyMul(uint a, uint b, uint p, uint p0i) {
		int a_ = unchecked((int)(a));
		int b_ = unchecked((int)(b));
		int p_ = unchecked((int)(p));
		int p0i_ = unchecked((int)(p0i));
		long z;
		long w;
		int d;
		z = ToUnsignedLong(a_) * ToUnsignedLong(b_);
		w = ((z * p0i_) & 0x7FFFFFFFL) * p_;
		d = (int)((z + w) >>> 31) - p_;
		d += p_ & -(d >>> 31);
		return unchecked((uint)(d));
	}

	/*
	 * Compute R2 = 2^62 mod p.
	 */
	private static uint ModPR2(uint p, uint p0i) {
		int p_ = unchecked((int)(p));
		int p0i_ = unchecked((int)(p0i));
		int z;
		/*
		 * Compute z = 2^31 mod p (this is the value 1 in Montgomery
		 * representation), then double it with an addition.
		 */
		z = unchecked((int)(ModPR(unchecked((uint)(p_)))));
		z = unchecked((int)(ModPAdd(unchecked((uint)(z)), unchecked((uint)(z)), unchecked((uint)(p_)))));
		/*
		 * Square it five times to obtain 2^32 in Montgomery representation
		 * (i.e. 2^63 mod p).
		 */
		z = unchecked((int)(ModPMontyMul(unchecked((uint)(z)), unchecked((uint)(z)), unchecked((uint)(p_)), unchecked((uint)(p0i_)))));
		z = unchecked((int)(ModPMontyMul(unchecked((uint)(z)), unchecked((uint)(z)), unchecked((uint)(p_)), unchecked((uint)(p0i_)))));
		z = unchecked((int)(ModPMontyMul(unchecked((uint)(z)), unchecked((uint)(z)), unchecked((uint)(p_)), unchecked((uint)(p0i_)))));
		z = unchecked((int)(ModPMontyMul(unchecked((uint)(z)), unchecked((uint)(z)), unchecked((uint)(p_)), unchecked((uint)(p0i_)))));
		z = unchecked((int)(ModPMontyMul(unchecked((uint)(z)), unchecked((uint)(z)), unchecked((uint)(p_)), unchecked((uint)(p0i_)))));
		/*
		 * Halve the value mod p to get 2^62.
		 */
		z = (z + (p_ & -(z & 1))) >>> 1;
		return unchecked((uint)(z));
	}

	/*
	 * Compute 2^(31*x) modulo p. This works for integers x up to 2^11.
	 * p must be prime such that 2^30 < p < 2^31; p0i must be equal to
	 * -1/p mod 2^31; R2 must be equal to 2^62 mod p.
	 */
	private static uint ModPRx(uint x, uint p, uint p0i, uint R2) {
		int x_ = unchecked((int)(x));
		int p_ = unchecked((int)(p));
		int p0i_ = unchecked((int)(p0i));
		int R2_ = unchecked((int)(R2));
		int i;
		int r;
		int z;
		/*
		 * 2^(31*x) = (2^31)*(2^(31*(x-1))); i.e. we want the Montgomery
		 * representation of (2^31)^e mod p, where e = x-1.
		 * R2 is 2^31 in Montgomery representation.
		 */
		x_--;
		r = R2_;
		z = unchecked((int)(ModPR(unchecked((uint)(p_)))));
		for (i = 0; (1 << i) <= x_; i++) {
			if ((x_ & (1 << i)) != 0) {
				z = unchecked((int)(ModPMontyMul(unchecked((uint)(z)), unchecked((uint)(r)), unchecked((uint)(p_)), unchecked((uint)(p0i_)))));
			}
			r = unchecked((int)(ModPMontyMul(unchecked((uint)(r)), unchecked((uint)(r)), unchecked((uint)(p_)), unchecked((uint)(p0i_)))));
		}
		return unchecked((uint)(z));
	}

	/*
	 * Division modulo p. If the divisor (b) is 0, then 0 is returned.
	 * This function computes proper results only when p is prime.
	 * Parameters:
	 *   a     dividend
	 *   b     divisor
	 *   p     odd prime modulus
	 *   p0i   -1/p mod 2^31
	 *   R     2^31 mod R
	 */
	private static uint ModPDiv(uint a, uint b, uint p, uint p0i, uint R) {
		int a_ = unchecked((int)(a));
		int b_ = unchecked((int)(b));
		int p_ = unchecked((int)(p));
		int p0i_ = unchecked((int)(p0i));
		int R_ = unchecked((int)(R));
		int z;
		int e;
		int i;
		e = p_ - 2;
		z = R_;
		for (i = 30; i >= 0; i--) {
			int z2;
			z = unchecked((int)(ModPMontyMul(unchecked((uint)(z)), unchecked((uint)(z)), unchecked((uint)(p_)), unchecked((uint)(p0i_)))));
			z2 = unchecked((int)(ModPMontyMul(unchecked((uint)(z)), unchecked((uint)(b_)), unchecked((uint)(p_)), unchecked((uint)(p0i_)))));
			z ^= (z ^ z2) & -(int)((e >>> i) & 1);
		}
		/*
		 * The loop above just assumed that b was in Montgomery
		 * representation, i.e. really contained b*R; under that
		 * assumption, it returns 1/b in Montgomery representation,
		 * which is R/b. But we gave it b in normal representation,
		 * so the loop really returned R/(b/R) = R^2/b.
		 *
		 * We want a/b, so we need one Montgomery multiplication with a,
		 * which also remove one of the R factors, and another such
		 * multiplication to remove the second R factor.
		 */
		z = unchecked((int)(ModPMontyMul(unchecked((uint)(z)), unchecked((uint)(1)), unchecked((uint)(p_)), unchecked((uint)(p0i_)))));
		return unchecked((uint)(unchecked((int)(ModPMontyMul(unchecked((uint)(a_)), unchecked((uint)(z)), unchecked((uint)(p_)), unchecked((uint)(p0i_)))))));
	}

	/*
	 * Bit-reversal index table.
	 */
	private static readonly short[] REV10 = new short[] { 0, 512, 256, 768, 128, 640, 384, 896, 64, 576, 320, 832, 192, 704, 448, 960, 32, 544, 288, 800, 160, 672, 416, 928, 96, 608, 352, 864, 224, 736, 480, 992, 16, 528, 272, 784, 144, 656, 400, 912, 80, 592, 336, 848, 208, 720, 464, 976, 48, 560, 304, 816, 176, 688, 432, 944, 112, 624, 368, 880, 240, 752, 496, 1008, 8, 520, 264, 776, 136, 648, 392, 904, 72, 584, 328, 840, 200, 712, 456, 968, 40, 552, 296, 808, 168, 680, 424, 936, 104, 616, 360, 872, 232, 744, 488, 1000, 24, 536, 280, 792, 152, 664, 408, 920, 88, 600, 344, 856, 216, 728, 472, 984, 56, 568, 312, 824, 184, 696, 440, 952, 120, 632, 376, 888, 248, 760, 504, 1016, 4, 516, 260, 772, 132, 644, 388, 900, 68, 580, 324, 836, 196, 708, 452, 964, 36, 548, 292, 804, 164, 676, 420, 932, 100, 612, 356, 868, 228, 740, 484, 996, 20, 532, 276, 788, 148, 660, 404, 916, 84, 596, 340, 852, 212, 724, 468, 980, 52, 564, 308, 820, 180, 692, 436, 948, 116, 628, 372, 884, 244, 756, 500, 1012, 12, 524, 268, 780, 140, 652, 396, 908, 76, 588, 332, 844, 204, 716, 460, 972, 44, 556, 300, 812, 172, 684, 428, 940, 108, 620, 364, 876, 236, 748, 492, 1004, 28, 540, 284, 796, 156, 668, 412, 924, 92, 604, 348, 860, 220, 732, 476, 988, 60, 572, 316, 828, 188, 700, 444, 956, 124, 636, 380, 892, 252, 764, 508, 1020, 2, 514, 258, 770, 130, 642, 386, 898, 66, 578, 322, 834, 194, 706, 450, 962, 34, 546, 290, 802, 162, 674, 418, 930, 98, 610, 354, 866, 226, 738, 482, 994, 18, 530, 274, 786, 146, 658, 402, 914, 82, 594, 338, 850, 210, 722, 466, 978, 50, 562, 306, 818, 178, 690, 434, 946, 114, 626, 370, 882, 242, 754, 498, 1010, 10, 522, 266, 778, 138, 650, 394, 906, 74, 586, 330, 842, 202, 714, 458, 970, 42, 554, 298, 810, 170, 682, 426, 938, 106, 618, 362, 874, 234, 746, 490, 1002, 26, 538, 282, 794, 154, 666, 410, 922, 90, 602, 346, 858, 218, 730, 474, 986, 58, 570, 314, 826, 186, 698, 442, 954, 122, 634, 378, 890, 250, 762, 506, 1018, 6, 518, 262, 774, 134, 646, 390, 902, 70, 582, 326, 838, 198, 710, 454, 966, 38, 550, 294, 806, 166, 678, 422, 934, 102, 614, 358, 870, 230, 742, 486, 998, 22, 534, 278, 790, 150, 662, 406, 918, 86, 598, 342, 854, 214, 726, 470, 982, 54, 566, 310, 822, 182, 694, 438, 950, 118, 630, 374, 886, 246, 758, 502, 1014, 14, 526, 270, 782, 142, 654, 398, 910, 78, 590, 334, 846, 206, 718, 462, 974, 46, 558, 302, 814, 174, 686, 430, 942, 110, 622, 366, 878, 238, 750, 494, 1006, 30, 542, 286, 798, 158, 670, 414, 926, 94, 606, 350, 862, 222, 734, 478, 990, 62, 574, 318, 830, 190, 702, 446, 958, 126, 638, 382, 894, 254, 766, 510, 1022, 1, 513, 257, 769, 129, 641, 385, 897, 65, 577, 321, 833, 193, 705, 449, 961, 33, 545, 289, 801, 161, 673, 417, 929, 97, 609, 353, 865, 225, 737, 481, 993, 17, 529, 273, 785, 145, 657, 401, 913, 81, 593, 337, 849, 209, 721, 465, 977, 49, 561, 305, 817, 177, 689, 433, 945, 113, 625, 369, 881, 241, 753, 497, 1009, 9, 521, 265, 777, 137, 649, 393, 905, 73, 585, 329, 841, 201, 713, 457, 969, 41, 553, 297, 809, 169, 681, 425, 937, 105, 617, 361, 873, 233, 745, 489, 1001, 25, 537, 281, 793, 153, 665, 409, 921, 89, 601, 345, 857, 217, 729, 473, 985, 57, 569, 313, 825, 185, 697, 441, 953, 121, 633, 377, 889, 249, 761, 505, 1017, 5, 517, 261, 773, 133, 645, 389, 901, 69, 581, 325, 837, 197, 709, 453, 965, 37, 549, 293, 805, 165, 677, 421, 933, 101, 613, 357, 869, 229, 741, 485, 997, 21, 533, 277, 789, 149, 661, 405, 917, 85, 597, 341, 853, 213, 725, 469, 981, 53, 565, 309, 821, 181, 693, 437, 949, 117, 629, 373, 885, 245, 757, 501, 1013, 13, 525, 269, 781, 141, 653, 397, 909, 77, 589, 333, 845, 205, 717, 461, 973, 45, 557, 301, 813, 173, 685, 429, 941, 109, 621, 365, 877, 237, 749, 493, 1005, 29, 541, 285, 797, 157, 669, 413, 925, 93, 605, 349, 861, 221, 733, 477, 989, 61, 573, 317, 829, 189, 701, 445, 957, 125, 637, 381, 893, 253, 765, 509, 1021, 3, 515, 259, 771, 131, 643, 387, 899, 67, 579, 323, 835, 195, 707, 451, 963, 35, 547, 291, 803, 163, 675, 419, 931, 99, 611, 355, 867, 227, 739, 483, 995, 19, 531, 275, 787, 147, 659, 403, 915, 83, 595, 339, 851, 211, 723, 467, 979, 51, 563, 307, 819, 179, 691, 435, 947, 115, 627, 371, 883, 243, 755, 499, 1011, 11, 523, 267, 779, 139, 651, 395, 907, 75, 587, 331, 843, 203, 715, 459, 971, 43, 555, 299, 811, 171, 683, 427, 939, 107, 619, 363, 875, 235, 747, 491, 1003, 27, 539, 283, 795, 155, 667, 411, 923, 91, 603, 347, 859, 219, 731, 475, 987, 59, 571, 315, 827, 187, 699, 443, 955, 123, 635, 379, 891, 251, 763, 507, 1019, 7, 519, 263, 775, 135, 647, 391, 903, 71, 583, 327, 839, 199, 711, 455, 967, 39, 551, 295, 807, 167, 679, 423, 935, 103, 615, 359, 871, 231, 743, 487, 999, 23, 535, 279, 791, 151, 663, 407, 919, 87, 599, 343, 855, 215, 727, 471, 983, 55, 567, 311, 823, 183, 695, 439, 951, 119, 631, 375, 887, 247, 759, 503, 1015, 15, 527, 271, 783, 143, 655, 399, 911, 79, 591, 335, 847, 207, 719, 463, 975, 47, 559, 303, 815, 175, 687, 431, 943, 111, 623, 367, 879, 239, 751, 495, 1007, 31, 543, 287, 799, 159, 671, 415, 927, 95, 607, 351, 863, 223, 735, 479, 991, 63, 575, 319, 831, 191, 703, 447, 959, 127, 639, 383, 895, 255, 767, 511, 1023 };

	/*
	 * Compute the roots for NTT and inverse NTT (binary case). Input
	 * parameter g is a primitive 2048-th root of 1 modulo p (i.e. g^1024 =
	 * -1 mod p). This fills gm[] and igm[] with powers of g and 1/g:
	 *   gm[rev(i)] = g^i mod p
	 *   igm[rev(i)] = (1/g)^i mod p
	 * where rev() is the "bit reversal" function over 10 bits. It fills
	 * the arrays only up to N = 2^logn values.
	 *
	 * The values stored in gm[] and igm[] are in Montgomery representation.
	 *
	 * p must be a prime such that p = 1 mod 2048.
	 */
	private static void ModPMkgm2(uint[] srcgm, int gm, uint[] srcigm, int igm, int logn, uint g, uint p, uint p0i) {
		int[] srcgm_ = ((int[])(object)srcgm);
		int[] srcigm_ = ((int[])(object)srcigm);
		int g_ = unchecked((int)(g));
		int p_ = unchecked((int)(p));
		int p0i_ = unchecked((int)(p0i));
		int u;
		int n;
		int k;
		int ig;
		int x1;
		int x2;
		int R2;
		n = Mkn(logn);
		/*
		 * We want g such that g^(2N) = 1 mod p, but the provided
		 * generator has order 2048. We must square it a few times.
		 */
		R2 = unchecked((int)(ModPR2(unchecked((uint)(p_)), unchecked((uint)(p0i_)))));
		g_ = unchecked((int)(ModPMontyMul(unchecked((uint)(g_)), unchecked((uint)(R2)), unchecked((uint)(p_)), unchecked((uint)(p0i_)))));
		for (k = logn; k < 10; k++) {
			g_ = unchecked((int)(ModPMontyMul(unchecked((uint)(g_)), unchecked((uint)(g_)), unchecked((uint)(p_)), unchecked((uint)(p0i_)))));
		}
		ig = unchecked((int)(ModPDiv(unchecked((uint)(R2)), unchecked((uint)(g_)), unchecked((uint)(p_)), unchecked((uint)(p0i_)), unchecked((uint)(unchecked((int)(ModPR(unchecked((uint)(p_))))))))));
		k = 10 - logn;
		x1 = x2 = unchecked((int)(ModPR(unchecked((uint)(p_)))));
		for (u = 0; u < n; u++) {
			int v;
			v = REV10[u << k];
			srcgm_[gm + v] = x1;
			srcigm_[igm + v] = x2;
			x1 = unchecked((int)(ModPMontyMul(unchecked((uint)(x1)), unchecked((uint)(g_)), unchecked((uint)(p_)), unchecked((uint)(p0i_)))));
			x2 = unchecked((int)(ModPMontyMul(unchecked((uint)(x2)), unchecked((uint)(ig)), unchecked((uint)(p_)), unchecked((uint)(p0i_)))));
		}
	}

	/*
	 * Compute the NTT over a polynomial (binary case). Polynomial elements
	 * are a[0], a[stride], a[2 * stride]...
	 */
	private static void ModPNtt2Ext(uint[] srca, int a, int stride, uint[] srcgm, int gm, int logn, uint p, uint p0i) {
		int[] srca_ = ((int[])(object)srca);
		int[] srcgm_ = ((int[])(object)srcgm);
		int p_ = unchecked((int)(p));
		int p0i_ = unchecked((int)(p0i));
		int t;
		int m;
		int n;
		if (logn == 0) {
			return;
		}
		n = Mkn(logn);
		t = n;
		for (m = 1; m < n; m <<= 1) {
			int ht;
			int u;
			int v1;
			ht = t >> 1;
			for (u = 0, v1 = 0; u < m; u++, v1 += t) {
				int s;
				int v;
				int r1;
				int r2;
				s = srcgm_[gm + m + u];
				r1 = a + v1 * stride;
				r2 = r1 + ht * stride;
				for (v = 0; v < ht; v++, r1 += stride, r2 += stride) {
					int x;
					int y;
					x = srca_[r1];
					y = unchecked((int)(ModPMontyMul(unchecked((uint)(srca_[r2])), unchecked((uint)(s)), unchecked((uint)(p_)), unchecked((uint)(p0i_)))));
					srca_[r1] = unchecked((int)(ModPAdd(unchecked((uint)(x)), unchecked((uint)(y)), unchecked((uint)(p_)))));
					srca_[r2] = unchecked((int)(ModPSub(unchecked((uint)(x)), unchecked((uint)(y)), unchecked((uint)(p_)))));
				}
			}
			t = ht;
		}
	}

	/*
	 * Compute the inverse NTT over a polynomial (binary case).
	 */
	private static void Modp_iNTT2_ext(int[] srca, int a, int stride, int[] srcigm, int igm, int logn, int p, int p0i) {
		int t;
		int m;
		int n;
		int k;
		int ni;
		int r;
		if (logn == 0) {
			return;
		}
		n = Mkn(logn);
		t = 1;
		for (m = n; m > 1; m >>= 1) {
			int hm;
			int dt;
			int u;
			int v1;
			hm = m >> 1;
			dt = t << 1;
			for (u = 0, v1 = 0; u < hm; u++, v1 += dt) {
				int s;
				int v;
				int r1;
				int r2;
				s = srcigm[igm + hm + u];
				r1 = a + v1 * stride;
				r2 = r1 + t * stride;
				for (v = 0; v < t; v++, r1 += stride, r2 += stride) {
					int x;
					int y;
					x = srca[r1];
					y = srca[r2];
					srca[r1] = unchecked((int)(ModPAdd(unchecked((uint)(x)), unchecked((uint)(y)), unchecked((uint)(p)))));
					srca[r2] = unchecked((int)(ModPMontyMul(unchecked((uint)(unchecked((int)(ModPSub(unchecked((uint)(x)), unchecked((uint)(y)), unchecked((uint)(p))))))), unchecked((uint)(s)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
				}
			}
			t = dt;
		}
		/*
		 * We need 1/n in Montgomery representation, i.e. R/n. Since
		 * 1 <= logn <= 10, R/n is an integer; morever, R/n <= 2^30 < p,
		 * thus a simple shift will do.
		 */
		ni = 1 << (31 - logn);
		for (k = 0, r = a; k < n; k++, r += stride) {
			srca[r] = unchecked((int)(ModPMontyMul(unchecked((uint)(srca[r])), unchecked((uint)(ni)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
		}
	}

	/*
	 * Simplified macros for NTT and iNTT (binary case) when the elements
	 * are consecutive in RAM.
	 */
	//    #define modp_NTT2(a, gm, logn, p, p0i)   modp_NTT2_ext(a, 1, gm, logn, p, p0i)
	private static void ModPNtt2(uint[] srca, int a, uint[] srcgm, int gm, int logn, uint p, uint p0i) {
		int[] srca_ = ((int[])(object)srca);
		int[] srcgm_ = ((int[])(object)srcgm);
		int p_ = unchecked((int)(p));
		int p0i_ = unchecked((int)(p0i));
		ModPNtt2Ext((uint[])(object)(srca_), a, 1, (uint[])(object)(srcgm_), gm, logn, unchecked((uint)(p_)), unchecked((uint)(p0i_)));
	}

	//    #define modp_iNTT2(a, igm, logn, p, p0i) modp_iNTT2_ext(a, 1, igm, logn, p, p0i)
	private static void Modp_iNTT2(int[] srca, int a, int[] srcigm, int igm, int logn, int p, int p0i) {
		Modp_iNTT2_ext(srca, a, 1, srcigm, igm, logn, p, p0i);
	}

	/*
	 * Given polynomial f in NTT representation modulo p, compute f' of degree
	 * less than N/2 such that f' = f0^2 - X*f1^2, where f0 and f1 are
	 * polynomials of degree less than N/2 such that f = f0(X^2) + X*f1(X^2).
	 *
	 * The new polynomial is written "in place" over the first N/2 elements
	 * of f.
	 *
	 * If applied logn times successively on a given polynomial, the resulting
	 * degree-0 polynomial is the resultant of f and X^N+1 modulo p.
	 *
	 * This function applies only to the binary case; it is invoked from
	 * solve_NTRU_binary_depth1().
	 */
	private static void ModPPolyRecRes(uint[] srcf, int f, int logn, uint p, uint p0i, uint R2) {
		int[] srcf_ = ((int[])(object)srcf);
		int p_ = unchecked((int)(p));
		int p0i_ = unchecked((int)(p0i));
		int R2_ = unchecked((int)(R2));
		int hn;
		int u;
		hn = 1 << (logn - 1);
		for (u = 0; u < hn; u++) {
			int w0;
			int w1;
			w0 = srcf_[f + (u << 1)];
			w1 = srcf_[f + (u << 1) + 1];
			srcf_[f + u] = unchecked((int)(ModPMontyMul(unchecked((uint)(unchecked((int)(ModPMontyMul(unchecked((uint)(w0)), unchecked((uint)(w1)), unchecked((uint)(p_)), unchecked((uint)(p0i_))))))), unchecked((uint)(R2_)), unchecked((uint)(p_)), unchecked((uint)(p0i_)))));
		}
	}

	/* ==================================================================== */
	/*
	 * Custom bignum implementation.
	 *
	 * This is a very reduced set of functionalities. We need to do the
	 * following operations:
	 *
	 *  - Rebuild the resultant and the polynomial coefficients from their
	 *    values modulo small primes (of length 31 bits each).
	 *
	 *  - Compute an extended GCD between the two computed resultants.
	 *
	 *  - Extract top bits and add scaled values during the successive steps
	 *    of Babai rounding.
	 *
	 * When rebuilding values using CRT, we must also recompute the product
	 * of the small prime factors. We always do it one small factor at a
	 * time, so the "complicated" operations can be done modulo the small
	 * prime with the modp_* functions. CRT coefficients (inverses) are
	 * precomputed.
	 *
	 * All values are positive until the last step: when the polynomial
	 * coefficients have been rebuilt, we normalize them around 0. But then,
	 * only additions and subtractions on the upper few bits are needed
	 * afterwards.
	 *
	 * We keep big integers as arrays of 31-bit words (in uint32_t values);
	 * the top bit of each uint32_t is kept equal to 0. Using 31-bit words
	 * makes it easier to keep track of carries. When negative values are
	 * used, two's complement is used.
	 */
	/*
	 * Subtract integer b from integer a. Both integers are supposed to have
	 * the same size. The carry (0 or 1) is returned. Source arrays a and b
	 * MUST be distinct.
	 *
	 * The operation is performed as described above if ctr = 1. If
	 * ctl = 0, the value a[] is unmodified, but all memory accesses are
	 * still performed, and the carry is computed and returned.
	 */
	private static void zint_sub(uint[] srca, int a, uint[] srcb, int b, int len, uint ctl) {
		int[] srca_ = ((int[])(object)srca);
		int[] srcb_ = ((int[])(object)srcb);
		int ctl_ = unchecked((int)(ctl));
		int u;
		int cc;
		int m;
		int aw;
		int w;
		int au;
		cc = 0;
		m = -ctl_;
		for (u = 0; u < len; u++) {
			au = a + u;
			aw = srca_[au];
			w = aw - srcb_[b + u] - cc;
			cc = w >>> 31;
			aw ^= ((w & 0x7FFFFFFF) ^ aw) & m;
			srca_[au] = aw;
		}
	}

	/*
	 * Mutiply the provided big integer m with a small value x.
	 * This function assumes that x < 2^31. The carry word is returned.
	 */
	private static uint zint_mul_small(uint[] srcm, int m, int mlen, uint x) {
		int[] srcm_ = ((int[])(object)srcm);
		int x_ = unchecked((int)(x));
		int u;
		int cc;
		cc = 0;
		for (u = 0; u < mlen; u++) {
			long z;
			z = ToUnsignedLong(srcm_[m + u]) * ToUnsignedLong(x_) + cc;
			srcm_[m + u] = (int)z & 0x7FFFFFFF;
			cc = (int)(z >> 31);
		}
		return unchecked((uint)(cc));
	}

	/*
	 * Reduce a big integer d modulo a small integer p.
	 * Rules:
	 *  d is unsigned
	 *  p is prime
	 *  2^30 < p < 2^31
	 *  p0i = -(1/p) mod 2^31
	 *  R2 = 2^62 mod p
	 */
	private static int Zint_mod_small_unsigned(int[] srcd, int d, int dlen, int p, int p0i, int R2) {
		/*
		 * Algorithm: we inject words one by one, starting with the high
		 * word. Each step is:
		 *  - multiply x by 2^31
		 *  - add new word
		 */
		int x = 0;
		int u = dlen;
		while (u-- > 0) {
			int w;
			x = unchecked((int)(ModPMontyMul(unchecked((uint)(x)), unchecked((uint)(R2)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
			w = srcd[d + u] - p;
			w += p & -(w >>> 31);
			x = unchecked((int)(ModPAdd(unchecked((uint)(x)), unchecked((uint)(w)), unchecked((uint)(p)))));
		}
		return x;
	}

	/*
	 * Similar to zint_mod_small_unsigned(), except that d may be signed.
	 * Extra parameter is Rx = 2^(31*dlen) mod p.
	 */
	private static uint zint_mod_small_signed(uint[] srcd, int d, int dlen, uint p, uint p0i, uint R2, uint Rx) {
		int[] srcd_ = ((int[])(object)srcd);
		int p_ = unchecked((int)(p));
		int p0i_ = unchecked((int)(p0i));
		int R2_ = unchecked((int)(R2));
		int Rx_ = unchecked((int)(Rx));
		int z;
		if (dlen == 0) {
			return unchecked((uint)(0));
		}
		z = Zint_mod_small_unsigned(srcd_, d, dlen, p_, p0i_, R2_);
		z = unchecked((int)(ModPSub(unchecked((uint)(z)), unchecked((uint)(Rx_ & -(srcd_[d + dlen - 1] >>> 30))), unchecked((uint)(p_)))));
		return unchecked((uint)(z));
	}

	/*
	 * Add y*s to x. x and y initially have length 'len' words; the new x
	 * has length 'len+1' words. 's' must fit on 31 bits. x[] and y[] must
	 * not overlap.
	 */
	private static void zint_add_mul_small(uint[] srcx, int x, uint[] srcy, int y, int len, uint s) {
		int[] srcx_ = ((int[])(object)srcx);
		int[] srcy_ = ((int[])(object)srcy);
		int s_ = unchecked((int)(s));
		int u;
		int cc;
		cc = 0;
		for (u = 0; u < len; u++) {
			int xw;
			int yw;
			long z;
			xw = srcx_[x + u];
			yw = srcy_[y + u];
			z = ToUnsignedLong(yw) * ToUnsignedLong(s_) + ToUnsignedLong(xw) + ToUnsignedLong(cc);
			srcx_[x + u] = (int)z & 0x7FFFFFFF;
			cc = (int)(z >>> 31);
		}
		srcx_[x + len] = cc;
	}

	/*
	 * Normalize a modular integer around 0: if x > p/2, then x is replaced
	 * with x - p (signed encoding with two's complement); otherwise, x is
	 * untouched. The two integers x and p are encoded over the same length.
	 */
	private static void zint_norm_zero(uint[] srcx, int x, uint[] srcp, int p, int len) {
		int[] srcx_ = ((int[])(object)srcx);
		int[] srcp_ = ((int[])(object)srcp);
		int u;
		int r;
		int bb;
		/*
		 * Compare x with p/2. We use the shifted version of p, and p
		 * is odd, so we really compare with (p-1)/2; we want to perform
		 * the subtraction if and only if x > (p-1)/2.
		 */
		r = 0;
		bb = 0;
		u = len;
		while (u-- > 0) {
			int wx;
			int wp;
			int cc;
			/*
			 * Get the two words to compare in wx and wp (both over
			 * 31 bits exactly).
			 */
			wx = srcx_[x + u];
			wp = (srcp_[p + u] >>> 1) | (bb << 30);
			bb = srcp_[p + u] & 1;
			/*
			 * We set cc to -1, 0 or 1, depending on whether wp is
			 * lower than, equal to, or greater than wx.
			 */
			cc = wp - wx;
			cc = ((-cc) >>> 31) | -(cc >>> 31);
			/*
			 * If r != 0 then it is either 1 or -1, and we keep its
			 * value. Otherwise, if r = 0, then we replace it with cc.
			 */
			r |= cc & ((r & 1) - 1);
		}
		/*
		 * At this point, r = -1, 0 or 1, depending on whether (p-1)/2
		 * is lower than, equal to, or greater than x. We thus want to
		 * do the subtraction only if r = -1.
		 */
		zint_sub((uint[])(object)(srcx_), x, (uint[])(object)(srcp_), p, len, unchecked((uint)(r >>> 31)));
	}

	/*
	 * Rebuild integers from their RNS representation. There are 'num'
	 * integers, and each consists in 'xlen' words. 'xx' points at that
	 * first word of the first integer; subsequent integers are accessed
	 * by adding 'xstride' repeatedly.
	 *
	 * The words of an integer are the RNS representation of that integer,
	 * using the provided 'primes' are moduli. This function replaces
	 * each integer with its multi-word value (little-endian order).
	 *
	 * If "normalize_signed" is non-zero, then the returned value is
	 * normalized to the -m/2..m/2 interval (where m is the product of all
	 * small prime moduli); two's complement is used for negative values.
	 */
	private static void zint_rebuild_CRT(int[] srcxx, int xx, int xlen, int xstride, int num, int normalize_signed, int[] srctmp, int tmp) {
		int u;
		int x;
		srctmp[tmp] = FalconSmallPrimeList.PRIMES[0].p;
		for (u = 1; u < xlen; u++) {
			/*
			 * At the entry of each loop iteration:
			 *  - the first u words of each array have been
			 *    reassembled;
			 *  - the first u words of tmp[] contains the
			 * product of the prime moduli processed so far.
			 *
			 * We call 'q' the product of all previous primes.
			 */
			int p;
			int p0i;
			int s;
			int R2;
			int v;
			p = FalconSmallPrimeList.PRIMES[u].p;
			s = FalconSmallPrimeList.PRIMES[u].s;
			p0i = Modp_ninv31(p);
			R2 = unchecked((int)(ModPR2(unchecked((uint)(p)), unchecked((uint)(p0i)))));
			for (v = 0, x = xx; v < num; v++, x += xstride) {
				int xp;
				int xq;
				int xr;
				/*
				 * xp = the integer x modulo the prime p for this
				 *      iteration
				 * xq = (x mod q) mod p
				 */
				xp = srcxx[x + u];
				xq = Zint_mod_small_unsigned(srcxx, x, u, p, p0i, R2);
				/*
				 * New value is (x mod q) + q * (s * (xp - xq) mod p)
				 */
				xr = unchecked((int)(ModPMontyMul(unchecked((uint)(s)), unchecked((uint)(unchecked((int)(ModPSub(unchecked((uint)(xp)), unchecked((uint)(xq)), unchecked((uint)(p))))))), unchecked((uint)(p)), unchecked((uint)(p0i)))));
				zint_add_mul_small((uint[])(object)(srcxx), x, (uint[])(object)(srctmp), tmp, u, unchecked((uint)(xr)));
			}
			/*
			 * Update product of primes in tmp[].
			 */
			srctmp[tmp + u] = unchecked((int)(zint_mul_small((uint[])(object)(srctmp), tmp, u, unchecked((uint)(p)))));
		}
		/*
		 * Normalize the reconstructed values around 0.
		 */
		if (normalize_signed != 0) {
			for (u = 0, x = xx; u < num; u++, x += xstride) {
				zint_norm_zero((uint[])(object)(srcxx), x, (uint[])(object)(srctmp), tmp, xlen);
			}
		}
	}

	/*
	 * Negate a big integer conditionally: value a is replaced with -a if
	 * and only if ctl = 1. Control value ctl must be 0 or 1.
	 */
	private static void zint_negate(uint[] srca, int a, int len, uint ctl) {
		int[] srca_ = ((int[])(object)srca);
		int ctl_ = unchecked((int)(ctl));
		int u;
		int cc;
		int m;
		/*
		 * If ctl = 1 then we flip the bits of a by XORing with
		 * 0x7FFFFFFF, and we add 1 to the value. If ctl = 0 then we XOR
		 * with 0 and add 0, which leaves the value unchanged.
		 */
		cc = ctl_;
		m = -ctl_ >>> 1;
		for (u = 0; u < len; u++) {
			int aw;
			aw = srca_[a + u];
			aw = (aw ^ m) + cc;
			srca_[a + u] = aw & 0x7FFFFFFF;
			cc = aw >>> 31;
		}
	}

	/*
	 * Replace a with (a*xa+b*xb)/(2^31) and b with (a*ya+b*yb)/(2^31).
	 * The low bits are dropped (the caller should compute the coefficients
	 * such that these dropped bits are all zeros). If either or both
	 * yields a negative value, then the value is negated.
	 *
	 * Returned value is:
	 *  0  both values were positive
	 *  1  new a had to be negated
	 *  2  new b had to be negated
	 *  3  both new a and new b had to be negated
	 *
	 * Coefficients xa, xb, ya and yb may use the full signed 32-bit range.
	 */
	private static uint zint_co_reduce(uint[] srca, int a, uint[] srcb, int b, int len, long xa, long xb, long ya, long yb) {
		int[] srca_ = ((int[])(object)srca);
		int[] srcb_ = ((int[])(object)srcb);
		int u;
		long cca;
		long ccb;
		int nega;
		int negb;
		cca = 0;
		ccb = 0;
		for (u = 0; u < len; u++) {
			int wa;
			int wb;
			long za;
			long zb;
			wa = srca_[a + u];
			wb = srcb_[b + u];
			za = wa * xa + wb * xb + cca;
			zb = wa * ya + wb * yb + ccb;
			if (u > 0) {
				srca_[a + u - 1] = (int)za & 0x7FFFFFFF;
				srcb_[b + u - 1] = (int)zb & 0x7FFFFFFF;
			}
			//            cca = *(int64_t *)&za >> 31;
			cca = za >> 31;
			//            ccb = *(int64_t *)&zb >> 31;
			ccb = zb >> 31;
		}
		srca_[a + len - 1] = (int)cca;
		srcb_[b + len - 1] = (int)ccb;
		nega = (int)(cca >>> 63);
		negb = (int)(ccb >>> 63);
		zint_negate((uint[])(object)(srca_), a, len, unchecked((uint)(nega)));
		zint_negate((uint[])(object)(srcb_), b, len, unchecked((uint)(negb)));
		return unchecked((uint)(nega | (negb << 1)));
	}

	/*
	 * Finish modular reduction. Rules on input parameters:
	 *
	 *   if neg = 1, then -m <= a < 0
	 *   if neg = 0, then 0 <= a < 2*m
	 *
	 * If neg = 0, then the top word of a[] is allowed to use 32 bits.
	 *
	 * Modulus m must be odd.
	 */
	private static void zint_finish_mod(uint[] srca, int a, int len, uint[] srcm, int m, uint neg) {
		int[] srca_ = ((int[])(object)srca);
		int[] srcm_ = ((int[])(object)srcm);
		int neg_ = unchecked((int)(neg));
		int u;
		int cc;
		int xm;
		int ym;
		/*
		 * First pass: compare a (assumed nonnegative) with m. Note that
		 * if the top word uses 32 bits, subtracting m must yield a
		 * value less than 2^31 since a < 2*m.
		 */
		cc = 0;
		for (u = 0; u < len; u++) {
			cc = (srca_[a + u] - srcm_[m + u] - cc) >>> 31;
		}
		/*
		 * If neg = 1 then we must add m (regardless of cc)
		 * If neg = 0 and cc = 0 then we must subtract m
		 * If neg = 0 and cc = 1 then we must do nothing
		 *
		 * In the loop below, we conditionally subtract either m or -m
		 * from a. Word xm is a word of m (if neg = 0) or -m (if neg = 1);
		 * but if neg = 0 and cc = 1, then ym = 0 and it forces mw to 0.
		 */
		xm = -neg_ >>> 1;
		ym = -(neg_ | (1 - cc));
		cc = neg_;
		for (u = 0; u < len; u++) {
			int aw;
			int mw;
			aw = srca_[a + u];
			mw = (srcm_[m + u] ^ xm) & ym;
			aw = aw - mw - cc;
			srca_[a + u] = aw & 0x7FFFFFFF;
			cc = aw >>> 31;
		}
	}

	/*
	 * Replace a with (a*xa+b*xb)/(2^31) mod m, and b with
	 * (a*ya+b*yb)/(2^31) mod m. Modulus m must be odd; m0i = -1/m[0] mod 2^31.
	 */
	private static void zint_co_reduce_mod(uint[] srca, int a, uint[] srcb, int b, uint[] srcm, int m, int len, uint m0i, long xa, long xb, long ya, long yb) {
		int[] srca_ = ((int[])(object)srca);
		int[] srcb_ = ((int[])(object)srcb);
		int[] srcm_ = ((int[])(object)srcm);
		int m0i_ = unchecked((int)(m0i));
		int u;
		long cca;
		long ccb;
		int fa;
		int fb;
		/*
		 * These are actually four combined Montgomery multiplications.
		 */
		cca = 0;
		ccb = 0;
		fa = ((srca_[a] * (int)xa + srcb_[b] * (int)xb) * m0i_) & 0x7FFFFFFF;
		fb = ((srca_[a] * (int)ya + srcb_[b] * (int)yb) * m0i_) & 0x7FFFFFFF;
		for (u = 0; u < len; u++) {
			int wa;
			int wb;
			long za;
			long zb;
			wa = srca_[a + u];
			wb = srcb_[b + u];
			za = wa * xa + wb * xb + srcm_[m + u] * ToUnsignedLong(fa) + cca;
			zb = wa * ya + wb * yb + srcm_[m + u] * ToUnsignedLong(fb) + ccb;
			if (u > 0) {
				srca_[a + u - 1] = (int)za & 0x7FFFFFFF;
				srcb_[b + u - 1] = (int)zb & 0x7FFFFFFF;
			}
			cca = za >> 31;
			ccb = zb >> 31;
		}
		srca_[a + len - 1] = (int)cca;
		srcb_[b + len - 1] = (int)ccb;
		/*
		 * At this point:
		 *   -m <= a < 2*m
		 *   -m <= b < 2*m
		 * (this is a case of Montgomery reduction)
		 * The top words of 'a' and 'b' may have a 32-th bit set.
		 * We want to add or subtract the modulus, as required.
		 */
		zint_finish_mod((uint[])(object)(srca_), a, len, (uint[])(object)(srcm_), m, unchecked((uint)((int)(cca >>> 63))));
		zint_finish_mod((uint[])(object)(srcb_), b, len, (uint[])(object)(srcm_), m, unchecked((uint)((int)(ccb >>> 63))));
	}

	/*
	 * Compute a GCD between two positive big integers x and y. The two
	 * integers must be odd. Returned value is 1 if the GCD is 1, 0
	 * otherwise. When 1 is returned, arrays u and v are filled with values
	 * such that:
	 *   0 <= u <= y
	 *   0 <= v <= x
	 *   x*u - y*v = 1
	 * x[] and y[] are unmodified. Both input values must have the same
	 * encoded length. Temporary array must be large enough to accommodate 4
	 * extra values of that length. Arrays u, v and tmp may not overlap with
	 * each other, or with either x or y.
	 */
	private static int zint_bezout(uint[] srcu, int u, uint[] srcv, int v, uint[] srcx, int x, uint[] srcy, int y, int len, uint[] srctmp, int tmp) {
		int[] srcu_ = ((int[])(object)srcu);
		int[] srcv_ = ((int[])(object)srcv);
		int[] srcx_ = ((int[])(object)srcx);
		int[] srcy_ = ((int[])(object)srcy);
		int[] srctmp_ = ((int[])(object)srctmp);
		/*
		 * Algorithm is an extended binary GCD. We maintain 6 values
		 * a, b, u0, u1, v0 and v1 with the following invariants:
		 *
		 *  a = x*u0 - y*v0
		 *  b = x*u1 - y*v1
		 *  0 <= a <= x
		 *  0 <= b <= y
		 *  0 <= u0 < y
		 *  0 <= v0 < x
		 *  0 <= u1 <= y
		 *  0 <= v1 < x
		 *
		 * Initial values are:
		 *
		 *  a = x   u0 = 1   v0 = 0
		 *  b = y   u1 = y   v1 = x-1
		 *
		 * Each iteration reduces either a or b, and maintains the
		 * invariants. Algorithm stops when a = b, at which point their
		 * common value is GCD(a,b) and (u0,v0) (or (u1,v1)) contains
		 * the values (u,v) we want to return.
		 *
		 * The formal definition of the algorithm is a sequence of steps:
		 *
		 *  - If a is even, then:
		 *        a <- a/2
		 *        u0 <- u0/2 mod y
		 *        v0 <- v0/2 mod x
		 *
		 *  - Otherwise, if b is even, then:
		 *        b <- b/2
		 *        u1 <- u1/2 mod y
		 *        v1 <- v1/2 mod x
		 *
		 *  - Otherwise, if a > b, then:
		 *        a <- (a-b)/2
		 *        u0 <- (u0-u1)/2 mod y
		 *        v0 <- (v0-v1)/2 mod x
		 *
		 *  - Otherwise:
		 *        b <- (b-a)/2
		 *        u1 <- (u1-u0)/2 mod y
		 *        v1 <- (v1-v0)/2 mod y
		 *
		 * We can show that the operations above preserve the invariants:
		 *
		 *  - If a is even, then u0 and v0 are either both even or both
		 *    odd (since a = x*u0 - y*v0, and x and y are both odd).
		 *    If u0 and v0 are both even, then (u0,v0) <- (u0/2,v0/2).
		 *    Otherwise, (u0,v0) <- ((u0+y)/2,(v0+x)/2). Either way,
		 *    the a = x*u0 - y*v0 invariant is preserved.
		 *
		 *  - The same holds for the case where b is even.
		 *
		 *  - If a and b are odd, and a > b, then:
		 *
		 *      a-b = x*(u0-u1) - y*(v0-v1)
		 *
		 *    In that situation, if u0 < u1, then x*(u0-u1) < 0, but
		 *    a-b > 0; therefore, it must be that v0 < v1, and the
		 *    first part of the update is: (u0,v0) <- (u0-u1+y,v0-v1+x),
		 *    which preserves the invariants. Otherwise, if u0 > u1,
		 *    then u0-u1 >= 1, thus x*(u0-u1) >= x. But a <= x and
		 *    b >= 0, hence a-b <= x. It follows that, in that case,
		 *    v0-v1 >= 0. The first part of the update is then:
		 *    (u0,v0) <- (u0-u1,v0-v1), which again preserves the
		 *    invariants.
		 *
		 *    Either way, once the subtraction is done, the new value of
		 *    a, which is the difference of two odd values, is even,
		 *    and the remaining of this step is a subcase of the
		 *    first algorithm case (i.e. when a is even).
		 *
		 *  - If a and b are odd, and b > a, then the a similar
		 *    argument holds.
		 *
		 * The values a and b start at x and y, respectively. Since x
		 * and y are odd, their GCD is odd, and it is easily seen that
		 * all steps conserve the GCD (GCD(a-b,b) = GCD(a, b);
		 * GCD(a/2,b) = GCD(a,b) if GCD(a,b) is odd). Moreover, either a
		 * or b is reduced by at least one bit at each iteration, so
		 * the algorithm necessarily converges on the case a = b, at
		 * which point the common value is the GCD.
		 *
		 * In the algorithm expressed above, when a = b, the fourth case
		 * applies, and sets b = 0. Since a contains the GCD of x and y,
		 * which are both odd, a must be odd, and subsequent iterations
		 * (if any) will simply divide b by 2 repeatedly, which has no
		 * consequence. Thus, the algorithm can run for more iterations
		 * than necessary; the final GCD will be in a, and the (u,v)
		 * coefficients will be (u0,v0).
		 *
		 *
		 * The presentation above is bit-by-bit. It can be sped up by
		 * noticing that all decisions are taken based on the low bits
		 * and high bits of a and b. We can extract the two top words
		 * and low word of each of a and b, and compute reduction
		 * parameters pa, pb, qa and qb such that the new values for
		 * a and b are:
		 *    a' = (a*pa + b*pb) / (2^31)
		 *    b' = (a*qa + b*qb) / (2^31)
		 * the two divisions being exact. The coefficients are obtained
		 * just from the extracted words, and may be slightly off, requiring
		 * an optional correction: if a' < 0, then we replace pa with -pa
		 * and pb with -pb. Each such step will reduce the total length
		 * (sum of lengths of a and b) by at least 30 bits at each
		 * iteration.
		 */
		int u0;
		int u1;
		int v0;
		int v1;
		int a;
		int b;
		int x0i;
		int y0i;
		int num;
		int rc;
		int j;
		if (len == 0) {
			return 0;
		}
		/*
		 * u0 and v0 are the u and v result buffers; the four other
		 * values (u1, v1, a and b) are taken from tmp[].
		 */
		u0 = u;
		v0 = v;
		u1 = tmp;
		v1 = u1 + len;
		a = v1 + len;
		b = a + len;
		/*
		 * We'll need the Montgomery reduction coefficients.
		 */
		x0i = Modp_ninv31(srcx_[x]);
		y0i = Modp_ninv31(srcy_[y]);
		/*
		 * Initialize a, b, u0, u1, v0 and v1.
		 *  a = x   u0 = 1   v0 = 0
		 *  b = y   u1 = y   v1 = x-1
		 * Note that x is odd, so computing x-1 is easy.
		 */
		// memcpy(a, x, len * sizeof *x);
		JavaSystem.Arraycopy(srcx_, x, srctmp_, a, len);
		// memcpy(b, y, len * sizeof *y);
		JavaSystem.Arraycopy(srcy_, y, srctmp_, b, len);
		// u0[0] = 1;
		srcu_[u0] = 1;
		// memset(u0 + 1, 0, (len - 1) * sizeof *u0);
		// memset(v0, 0, len * sizeof *v0);
		srcv_[v0] = 0;
		for (int i = 1; i < len; i++) {
			srcu_[u0 + i] = 0;
			srcv_[v0 + i] = 0;
		}
		// memcpy(u1, y, len * sizeof *u1);
		JavaSystem.Arraycopy(srcy_, y, srctmp_, u1, len);
		// memcpy(v1, x, len * sizeof *v1);
		JavaSystem.Arraycopy(srcx_, x, srctmp_, v1, len);
		// v1[0] --;
		srctmp_[v1]--;
		/*
		 * Each input operand may be as large as 31*len bits, and we
		 * reduce the total length by at least 30 bits at each iteration.
		 */
		for (num = 62 * len + 30; num >= 30; num -= 30) {
			int c0;
			int c1;
			int a0;
			int a1;
			int b0;
			int b1;
			long a_hi;
			long b_hi;
			int a_lo;
			int b_lo;
			long pa;
			long pb;
			long qa;
			long qb;
			int i;
			int r;
			/*
			 * Extract the top words of a and b. If j is the highest
			 * index >= 1 such that a[j] != 0 or b[j] != 0, then we
			 * want (a[j] << 31) + a[j-1] and (b[j] << 31) + b[j-1].
			 * If a and b are down to one word each, then we use
			 * a[0] and b[0].
			 */
			c0 = -1;
			c1 = -1;
			a0 = 0;
			a1 = 0;
			b0 = 0;
			b1 = 0;
			j = len;
			while (j-- > 0) {
				int aw;
				int bw;
				aw = srctmp_[a + j];
				bw = srctmp_[b + j];
				a0 ^= (a0 ^ aw) & c0;
				a1 ^= (a1 ^ aw) & c1;
				b0 ^= (b0 ^ bw) & c0;
				b1 ^= (b1 ^ bw) & c1;
				c1 = c0;
				c0 &= (((aw | bw) + 0x7FFFFFFF) >>> 31) - 1;
			}
			/*
			 * If c1 = 0, then we grabbed two words for a and b.
			 * If c1 != 0 but c0 = 0, then we grabbed one word. It
			 * is not possible that c1 != 0 and c0 != 0, because that
			 * would mean that both integers are zero.
			 */
			a1 |= a0 & c1;
			a0 &= ~c1;
			b1 |= b0 & c1;
			b0 &= ~c1;
			a_hi = (ToUnsignedLong(a0) << 31) + ToUnsignedLong(a1);
			b_hi = (ToUnsignedLong(b0) << 31) + ToUnsignedLong(b1);
			a_lo = srctmp_[a];
			b_lo = srctmp_[b];
			/*
			 * Compute reduction factors:
			 *
			 *   a' = a*pa + b*pb
			 *   b' = a*qa + b*qb
			 *
			 * such that a' and b' are both multiple of 2^31, but are
			 * only marginally larger than a and b.
			 */
			pa = 1;
			pb = 0;
			qa = 0;
			qb = 1;
			for (i = 0; i < 31; i++) {
				/*
				 * At each iteration:
				 *
				 *   a <- (a-b)/2 if: a is odd, b is odd, a_hi > b_hi
				 *   b <- (b-a)/2 if: a is odd, b is odd, a_hi <= b_hi
				 *   a <- a/2 if: a is even
				 *   b <- b/2 if: a is odd, b is even
				 *
				 * We multiply a_lo and b_lo by 2 at each
				 * iteration, thus a division by 2 really is a
				 * non-multiplication by 2.
				 */
				int rt;
				int oa;
				int ob;
				int cAB;
				int cBA;
				int cA;
				long rz;
				/*
				 * rt = 1 if a_hi > b_hi, 0 otherwise.
				 */
				rz = b_hi - a_hi;
				rt = (int)((rz ^ ((a_hi ^ b_hi) & (a_hi ^ rz))) >>> 63);
				/*
				 * cAB = 1 if b must be subtracted from a
				 * cBA = 1 if a must be subtracted from b
				 * cA = 1 if a must be divided by 2
				 *
				 * Rules:
				 *
				 *   cAB and cBA cannot both be 1.
				 *   If a is not divided by 2, b is.
				 */
				oa = (a_lo >> i) & 1;
				ob = (b_lo >> i) & 1;
				cAB = oa & ob & rt;
				cBA = oa & ob & ~rt;
				cA = cAB | (oa ^ 1);
				/*
				 * Conditional subtractions.
				 */
				a_lo -= b_lo & -cAB;
				a_hi -= b_hi & -ToUnsignedLong(cAB);
				pa -= qa & -(long)cAB;
				pb -= qb & -(long)cAB;
				b_lo -= a_lo & -cBA;
				b_hi -= a_hi & -ToUnsignedLong(cBA);
				qa -= pa & -(long)cBA;
				qb -= pb & -(long)cBA;
				/*
				 * Shifting.
				 */
				a_lo += a_lo & (cA - 1);
				pa += pa & ((long)cA - 1);
				pb += pb & ((long)cA - 1);
				a_hi ^= (a_hi ^ (a_hi >> 1)) & -ToUnsignedLong(cA);
				b_lo += b_lo & -cA;
				qa += qa & -(long)cA;
				qb += qb & -(long)cA;
				b_hi ^= (b_hi ^ (b_hi >> 1)) & (ToUnsignedLong(cA) - 1);
			}
			/*
			 * Apply the computed parameters to our values. We
			 * may have to correct pa and pb depending on the
			 * returned value of zint_co_reduce() (when a and/or b
			 * had to be negated).
			 */
			r = unchecked((int)(zint_co_reduce((uint[])(object)(srctmp_), a, (uint[])(object)(srctmp_), b, len, pa, pb, qa, qb)));
			pa -= (pa + pa) & -(long)(r & 1);
			pb -= (pb + pb) & -(long)(r & 1);
			qa -= (qa + qa) & -(long)(r >>> 1);
			qb -= (qb + qb) & -(long)(r >>> 1);
			zint_co_reduce_mod((uint[])(object)(srcu_), u0, (uint[])(object)(srctmp_), u1, (uint[])(object)(srcy_), y, len, unchecked((uint)(y0i)), pa, pb, qa, qb);
			zint_co_reduce_mod((uint[])(object)(srcv_), v0, (uint[])(object)(srctmp_), v1, (uint[])(object)(srcx_), x, len, unchecked((uint)(x0i)), pa, pb, qa, qb);
		}
		/*
		 * At that point, array a[] should contain the GCD, and the
		 * results (u,v) should already be set. We check that the GCD
		 * is indeed 1. We also check that the two operands x and y
		 * are odd.
		 */
		rc = srctmp_[a] ^ 1;
		for (j = 1; j < len; j++) {
			rc |= srctmp_[a + j];
		}
		return ((1 - ((rc | -rc) >>> 31)) & srcx_[x] & srcy_[y]);
	}

	/*
	 * Add k*y*2^sc to x. The result is assumed to fit in the array of
	 * size xlen (truncation is applied if necessary).
	 * Scale factor 'sc' is provided as sch and scl, such that:
	 *   sch = sc / 31
	 *   scl = sc % 31
	 * xlen MUST NOT be lower than ylen.
	 *
	 * x[] and y[] are both signed integers, using two's complement for
	 * negative values.
	 */
	private static void zint_add_scaled_mul_small(uint[] srcx, int x, int xlen, uint[] srcy, int y, int ylen, int k, uint sch, uint scl) {
		int[] srcx_ = ((int[])(object)srcx);
		int[] srcy_ = ((int[])(object)srcy);
		int sch_ = unchecked((int)(sch));
		int scl_ = unchecked((int)(scl));
		int u;
		int ysign;
		int tw;
		int cc;
		if (ylen == 0) {
			return;
		}
		ysign = -(srcy_[y + ylen - 1] >>> 30) >>> 1;
		tw = 0;
		cc = 0;
		for (u = sch_; u < xlen; u++) {
			int v;
			int wy;
			int wys;
			int ccu;
			long z;
			/*
			 * Get the next word of y (scaled).
			 */
			v = u - sch_;
			wy = v < ylen ? srcy_[y + v] : ysign;
			wys = ((wy << scl_) & 0x7FFFFFFF) | tw;
			tw = wy >>> (31 - scl_);
			/*
			 * The expression below does not overflow.
			 */
			z = (ToUnsignedLong(wys) * (long)k + ToUnsignedLong(srcx_[x + u]) + cc);
			srcx_[x + u] = (int)z & 0x7FFFFFFF;
			/*
			 * Right-shifting the signed value z would yield
			 * implementation-defined results (arithmetic shift is
			 * not guaranteed). However, we can cast to unsigned,
			 * and get the next carry as an unsigned word. We can
			 * then convert it back to signed by using the guaranteed
			 * fact that 'int32_t' uses two's complement with no
			 * trap representation or padding bit, and with a layout
			 * compatible with that of 'uint32_t'.
			 */
			ccu = (int)(z >>> 31);
			cc = ccu;
		}
	}

	/*
	 * Subtract y*2^sc from x. The result is assumed to fit in the array of
	 * size xlen (truncation is applied if necessary).
	 * Scale factor 'sc' is provided as sch and scl, such that:
	 *   sch = sc / 31
	 *   scl = sc % 31
	 * xlen MUST NOT be lower than ylen.
	 *
	 * x[] and y[] are both signed integers, using two's complement for
	 * negative values.
	 */
	private static void zint_sub_scaled(uint[] srcx, int x, int xlen, uint[] srcy, int y, int ylen, uint sch, uint scl) {
		int[] srcx_ = ((int[])(object)srcx);
		int[] srcy_ = ((int[])(object)srcy);
		int sch_ = unchecked((int)(sch));
		int scl_ = unchecked((int)(scl));
		int u;
		int ysign;
		int tw;
		int cc;
		if (ylen == 0) {
			return;
		}
		ysign = -(srcy_[y + ylen - 1] >>> 30) >>> 1;
		tw = 0;
		cc = 0;
		for (u = sch_; u < xlen; u++) {
			int v;
			int w;
			int wy;
			int wys;
			/*
			 * Get the next word of y (scaled).
			 */
			v = u - sch_;
			wy = v < ylen ? srcy_[y + v] : ysign;
			wys = ((wy << scl_) & 0x7FFFFFFF) | tw;
			tw = wy >>> (31 - scl_);
			w = srcx_[x + u] - wys - cc;
			srcx_[x + u] = w & 0x7FFFFFFF;
			cc = w >>> 31;
		}
	}

	/*
	 * Convert a one-word signed big integer into a signed value.
	 */
	private static int zint_one_to_plain(uint[] srcx, int x) {
		int[] srcx_ = ((int[])(object)srcx);
		int w;
		w = srcx_[x];
		w |= (w & 0x40000000) << 1;
		return w;
	}

	/* ==================================================================== */
	/*
	 * Convert a polynomial to floating-point values.
	 *
	 * Each coefficient has length flen words, and starts fstride words after
	 * the previous.
	 *
	 * IEEE-754 binary64 values can represent values in a finite range,
	 * roughly 2^(-1023) to 2^(+1023); thus, if coefficients are too large,
	 * they should be "trimmed" by pointing not to the lowest word of each,
	 * but upper.
	 */
	private static void poly_big_to_fp(double[] srcd, int doff, int[] srcf, int f, int flen, int fstride, int logn) {
		int n;
		int u;
		n = Mkn(logn);
		if (flen == 0) {
			for (u = 0; u < n; u++) {
				srcd[doff + u] = FprEngine.FprZero;
			}
			return;
		}
		for (u = 0; u < n; u++, f += fstride) {
			int v;
			int neg;
			int cc;
			int xm;
			double x;
			double fsc;
			/*
			 * Get sign of the integer; if it is negative, then we
			 * will load its absolute value instead, and negate the
			 * result.
			 */
			neg = -(srcf[f + flen - 1] >>> 30);
			xm = neg >>> 1;
			cc = neg & 1;
			x = FprEngine.FprZero;
			fsc = FprEngine.FprOne;
			for (v = 0; v < flen; v++, fsc *= FprEngine.fpr_ptwo31) {
				int w = (srcf[f + v] ^ xm) + cc;
				cc = w >>> 31;
				w &= 0x7FFFFFFF;
				w -= (w << 1) & neg;
				x += w * fsc;
			}
			srcd[doff + u] = x;
		}
	}

	/*
	 * Convert a polynomial to small integers. Source values are supposed
	 * to be one-word integers, signed over 31 bits. Returned value is 0
	 * if any of the coefficients exceeds the provided limit (in absolute
	 * value), or 1 on success.
	 *
	 * This is not constant-time; this is not a problem here, because on
	 * any failure, the NTRU-solving process will be deemed to have failed
	 * and the (f,g) polynomials will be discarded.
	 */
	private static int poly_big_to_small(byte[] srcd, int d, int[] srcs, int s, int lim, int logn) {
		int n;
		int u;
		n = Mkn(logn);
		for (u = 0; u < n; u++) {
			int z;
			z = zint_one_to_plain((uint[])(object)(srcs), s + u);
			if (z < -lim || z > lim) {
				return 0;
			}
			srcd[d + u] = (byte)z;
		}
		return 1;
	}

	/*
	 * Subtract k*f from F, where F, f and k are polynomials modulo X^N+1.
	 * Coefficients of polynomial k are small integers (signed values in the
	 * -2^31..2^31 range) scaled by 2^sc. Value sc is provided as sch = sc / 31
	 * and scl = sc % 31.
	 *
	 * This function implements the basic quadratic multiplication algorithm,
	 * which is efficient in space (no extra buffer needed) but slow at
	 * high degree.
	 */
	private static void poly_sub_scaled(int[] srcF, int F, int Flen, int Fstride, int[] srcf, int f, int flen, int fstride, int[] srck, int sch, int scl, int logn) {
		int n;
		int u;
		n = Mkn(logn);
		for (u = 0; u < n; u++) {
			int kf;
			int v;
			int x;
			int y;
			kf = -srck[u];
			x = F + u * Fstride;
			y = f;
			for (v = 0; v < n; v++) {
				zint_add_scaled_mul_small((uint[])(object)(srcF), x, Flen, (uint[])(object)(srcf), y, flen, kf, unchecked((uint)(sch)), unchecked((uint)(scl)));
				if (u + v == n - 1) {
					x = F;
					kf = -kf;
				}
				else {
					x += Fstride;
				}
				y += fstride;
			}
		}
	}

	/*
	 * Subtract k*f from F. Coefficients of polynomial k are small integers
	 * (signed values in the -2^31..2^31 range) scaled by 2^sc. This function
	 * assumes that the degree is large, and integers relatively small.
	 * The value sc is provided as sch = sc / 31 and scl = sc % 31.
	 */
	private static void poly_sub_scaled_ntt(int[] srcF, int F, int Flen, int Fstride, int[] srcf, int f, int flen, int fstride, int[] srck, int sch, int scl, int logn, int[] srctmp, int tmp) {
		int gm;
		int igm;
		int fk;
		int t1;
		int x;
		int y;
		int n;
		int u;
		int tlen;
		//        FalconSmallPrime[] primes;
		n = Mkn(logn);
		tlen = flen + 1;
		gm = tmp;
		igm = gm + Mkn(logn);
		fk = igm + Mkn(logn);
		t1 = fk + n * tlen;
		//        primes = this.primes.PRIMES;
		/*
		 * Compute k*f in fk[], in RNS notation.
		 */
		for (u = 0; u < tlen; u++) {
			int p;
			int p0i;
			int R2;
			int Rx;
			int v;
			p = FalconSmallPrimeList.PRIMES[u].p;
			p0i = Modp_ninv31(p);
			R2 = unchecked((int)(ModPR2(unchecked((uint)(p)), unchecked((uint)(p0i)))));
			Rx = unchecked((int)(ModPRx(unchecked((uint)(flen)), unchecked((uint)(p)), unchecked((uint)(p0i)), unchecked((uint)(R2)))));
			ModPMkgm2((uint[])(object)(srctmp), gm, (uint[])(object)(srctmp), igm, logn, unchecked((uint)(FalconSmallPrimeList.PRIMES[u].g)), unchecked((uint)(p)), unchecked((uint)(p0i)));
			for (v = 0; v < n; v++) {
				srctmp[t1 + v] = unchecked((int)(ModPSet(srck[v], unchecked((uint)(p)))));
			}
			ModPNtt2((uint[])(object)(srctmp), t1, (uint[])(object)(srctmp), gm, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
			for (v = 0, y = f, x = fk + u; v < n; v++, y += fstride, x += tlen) {
				srctmp[x] = unchecked((int)(zint_mod_small_signed((uint[])(object)(srcf), y, flen, unchecked((uint)(p)), unchecked((uint)(p0i)), unchecked((uint)(R2)), unchecked((uint)(Rx)))));
			}
			ModPNtt2Ext((uint[])(object)(srctmp), fk + u, tlen, (uint[])(object)(srctmp), gm, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
			for (v = 0, x = fk + u; v < n; v++, x += tlen) {
				srctmp[x] = unchecked((int)(ModPMontyMul(unchecked((uint)(unchecked((int)(ModPMontyMul(unchecked((uint)(srctmp[t1 + v])), unchecked((uint)(srctmp[x])), unchecked((uint)(p)), unchecked((uint)(p0i))))))), unchecked((uint)(R2)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
			}
			Modp_iNTT2_ext(srctmp, fk + u, tlen, srctmp, igm, logn, p, p0i);
		}
		/*
		 * Rebuild k*f.
		 */
		zint_rebuild_CRT(srctmp, fk, tlen, tlen, n, 1, srctmp, t1);
		/*
		 * Subtract k*f, scaled, from F.
		 */
		for (u = 0, x = F, y = fk; u < n; u++, x += Fstride, y += tlen) {
			zint_sub_scaled((uint[])(object)(srcF), x, Flen, (uint[])(object)(srctmp), y, tlen, unchecked((uint)(sch)), unchecked((uint)(scl)));
		}
	}

	/* ==================================================================== */
	/*
	 * Get a random 8-byte integer from a SHAKE-based RNG. This function
	 * ensures consistent interpretation of the SHAKE output so that
	 * the same values will be obtained over different platforms, in case
	 * a known seed is used.
	 *
	 * The caller supplies an 8-byte scratch buffer; mkgauss reads f and g
	 * coefficient-by-coefficient (2 calls per Gaussian sample, ~16K calls
	 * per Falcon-1024 keygen attempt) so a per-call allocation here would
	 * be the dominant byte[] allocator in the keygen path.
	 */
	private static ulong get_rng_u64(ShakeDigest rng, byte[] tmp8) {
		rng.Output(tmp8, 0, 8);
		return unchecked((ulong)(Pack.LittleEndianToLong(tmp8, 0)));
	}

	/*
	 * Table below incarnates a discrete Gaussian distribution:
	 *    D(x) = exp(-(x^2)/(2*sigma^2))
	 * where sigma = 1.17*sqrt(q/(2*N)), q = 12289, and N = 1024.
	 * Element 0 of the table is P(x = 0).
	 * For k > 0, element k is P(x >= k+1 | x > 0).
	 * Probabilities are scaled up by 2^63.
	 */
	private static readonly long[] gauss_1024_12289 = new long[] { 1283868770400643928L, 6416574995475331444L, 4078260278032692663L, 2353523259288686585L, 1227179971273316331L, 575931623374121527L, 242543240509105209L, 91437049221049666L, 30799446349977173L, 9255276791179340L, 2478152334826140L, 590642893610164L, 125206034929641L, 23590435911403L, 3948334035941L, 586753615614L, 77391054539L, 9056793210L, 940121950L, 86539696L, 7062824L, 510971L, 32764L, 1862L, 94L, 4L, 0L };

	/*
	 * Generate a random value with a Gaussian distribution centered on 0.
	 * The RNG must be ready for extraction (already flipped).
	 *
	 * Distribution has standard deviation 1.17*sqrt(q/(2*N)). The
	 * precomputed table is for N = 1024. Since the sum of two independent
	 * values of standard deviation sigma has standard deviation
	 * sigma*sqrt(2), then we can just generate more values and add them
	 * together for lower dimensions.
	 */
	private static int mkgauss(ShakeDigest rng, int logn, byte[] rngBuf8) {
		int u;
		int g;
		int val;
		g = 1 << (10 - logn);
		val = 0;
		for (u = 0; u < g; u++) {
			/*
			 * Each iteration generates one value with the
			 * Gaussian distribution for N = 1024.
			 *
			 * We use two random 64-bit values. First value
			 * decides on whether the generated value is 0, and,
			 * if not, the sign of the value. Second random 64-bit
			 * word is used to generate the non-zero value.
			 *
			 * For constant-time code we have to read the complete
			 * table. This has negligible cost, compared with the
			 * remainder of the keygen process (solving the NTRU
			 * equation).
			 */
			long r;
			int f;
			int v;
			int k;
			int neg;
			/*
			 * First value:
			 *  - flag 'neg' is randomly selected to be 0 or 1.
			 *  - flag 'f' is set to 1 if the generated value is zero,
			 *    or set to 0 otherwise.
			 */
			r = unchecked((long)(get_rng_u64(rng, rngBuf8)));
			neg = (int)(r >>> 63);
			r &= ~(1L << 63);
			f = (int)((r - gauss_1024_12289[0]) >>> 63);
			/*
			 * We produce a new random 63-bit integer r, and go over
			 * the array, starting at index 1. We store in v the
			 * index of the first array element which is not greater
			 * than r, unless the flag f was already 1.
			 */
			v = 0;
			r = unchecked((long)(get_rng_u64(rng, rngBuf8)));
			r &= ~(1L << 63);
			for (k = 1; k < gauss_1024_12289.Length; k++) {
				int t;
				t = (int)((r - gauss_1024_12289[k]) >>> 63) ^ 1;
				v |= k & -(t & (f ^ 1));
				f |= t;
			}
			/*
			 * We apply the sign ('neg' flag). If the value is zero,
			 * the sign has no effect.
			 */
			v = (v ^ -neg) + neg;
			/*
			 * Generated value is added to val.
			 */
			val += v;
		}
		return val;
	}

	/*
	 * The MAX_BL_SMALL[] and MAX_BL_LARGE[] contain the lengths, in 31-bit
	 * words, of intermediate values in the computation:
	 *
	 *   MAX_BL_SMALL[depth]: length for the input f and g at that depth
	 *   MAX_BL_LARGE[depth]: length for the unreduced F and G at that depth
	 *
	 * Rules:
	 *
	 *  - Within an array, values grow.
	 *
	 *  - The 'SMALL' array must have an entry for maximum depth, corresponding
	 *    to the size of values used in the binary GCD. There is no such value
	 *    for the 'LARGE' array (the binary GCD yields already reduced
	 *    coefficients).
	 *
	 *  - MAX_BL_LARGE[depth] >= MAX_BL_SMALL[depth + 1].
	 *
	 *  - Values must be large enough to handle the common cases, with some
	 *    margins.
	 *
	 *  - Values must not be "too large" either because we will convert some
	 *    integers into floating-point values by considering the top 10 words,
	 *    i.e. 310 bits; hence, for values of length more than 10 words, we
	 *    should take care to have the length centered on the expected size.
	 *
	 * The following average lengths, in bits, have been measured on thousands
	 * of random keys (fg = max length of the absolute value of coefficients
	 * of f and g at that depth; FG = idem for the unreduced F and G; for the
	 * maximum depth, F and G are the output of binary GCD, multiplied by q;
	 * for each value, the average and standard deviation are provided).
	 *
	 * Binary case:
	 *    depth: 10    fg: 6307.52 (24.48)    FG: 6319.66 (24.51)
	 *    depth:  9    fg: 3138.35 (12.25)    FG: 9403.29 (27.55)
	 *    depth:  8    fg: 1576.87 ( 7.49)    FG: 4703.30 (14.77)
	 *    depth:  7    fg:  794.17 ( 4.98)    FG: 2361.84 ( 9.31)
	 *    depth:  6    fg:  400.67 ( 3.10)    FG: 1188.68 ( 6.04)
	 *    depth:  5    fg:  202.22 ( 1.87)    FG:  599.81 ( 3.87)
	 *    depth:  4    fg:  101.62 ( 1.02)    FG:  303.49 ( 2.38)
	 *    depth:  3    fg:   50.37 ( 0.53)    FG:  153.65 ( 1.39)
	 *    depth:  2    fg:   24.07 ( 0.25)    FG:   78.20 ( 0.73)
	 *    depth:  1    fg:   10.99 ( 0.08)    FG:   39.82 ( 0.41)
	 *    depth:  0    fg:    4.00 ( 0.00)    FG:   19.61 ( 0.49)
	 *
	 * Integers are actually represented either in binary notation over
	 * 31-bit words (signed, using two's complement), or in RNS, modulo
	 * many small primes. These small primes are close to, but slightly
	 * lower than, 2^31. Use of RNS loses less than two bits, even for
	 * the largest values.
	 *
	 * IMPORTANT: if these values are modified, then the temporary buffer
	 * sizes (FALCON_KEYGEN_TEMP_*, in inner.h) must be recomputed
	 * accordingly.
	 */
	private static readonly int[] MaxBLSmall = new int[] { 1, 1, 2, 2, 4, 7, 14, 27, 53, 106, 209 };

	private static readonly int[] MaxBLLARGE = new int[] { 2, 2, 5, 7, 12, 21, 40, 78, 157, 308 };

	/*
	 * Average and standard deviation for the maximum size (in bits) of
	 * coefficients of (f,g), depending on depth. These values are used
	 * to compute bounds for Babai's reduction.
	 */
	private static readonly int[] BitLengthAvg = new int[] { 4, 11, 24, 50, 102, 202, 401, 794, 1577, 3138, 6308 };

	private static readonly int[] BitLengthStd = new int[] { 0, 1, 1, 1, 1, 2, 4, 5, 8, 13, 25 };

	/*
	 * Minimal recursion depth at which we rebuild intermediate values
	 * when reconstructing f and g.
	 */
	private const int DepthInt_FG = 4;

	/*
	 * Compute squared norm of a short vector. Returned value is saturated to
	 * 2^32-1 if it is not lower than 2^31.
	 */
	private static int poly_small_sqnorm(byte[] srcf, int logn) {
		int n;
		int u;
		int s;
		int ng;
		n = Mkn(logn);
		s = 0;
		ng = 0;
		for (u = 0; u < n; u++) {
			int z;
			z = (sbyte)srcf[u];
			s += (z * z);
			ng |= s;
		}
		return s | -(ng >>> 31);
	}

	/*
	 * Convert a small vector to floating point.
	 */
	private static void poly_small_to_fp(double[] srcx, int x, byte[] srcf, int logn) {
		int n;
		int u;
		n = Mkn(logn);
		for (u = 0; u < n; u++) {
			srcx[x + u] = (sbyte)srcf[u];
		}
	}

	/*
	 * Input: f,g of degree N = 2^logn; 'depth' is used only to get their
	 * individual length.
	 *
	 * Output: f',g' of degree N/2, with the length for 'depth+1'.
	 *
	 * Values are in RNS; input and/or output may also be in NTT.
	 */
	private static void make_fg_step(uint[] srcdata, int data, int logn, int depth, int in_ntt, int out_ntt) {
		int[] srcdata_ = ((int[])(object)srcdata);
		int n;
		int hn;
		int u;
		int slen;
		int tlen;
		int fd;
		int gd;
		int fs;
		int gs;
		int gm;
		int igm;
		int t1;
		//FalconSmallPrime[] primes;
		n = 1 << logn;
		hn = n >> 1;
		slen = MaxBLSmall[depth];
		tlen = MaxBLSmall[depth + 1];
		//primes = FalconSmallPrimeList.PRIMES;
		/*
		 * Prepare room for the result.
		 */
		fd = data;
		gd = fd + hn * tlen;
		fs = gd + hn * tlen;
		gs = fs + n * slen;
		gm = gs + n * slen;
		igm = gm + n;
		t1 = igm + n;
		//        memmove(fs, data, 2 * n * slen * sizeof *data);
		JavaSystem.Arraycopy(srcdata_, data, srcdata_, fs, 2 * n * slen);
		/*
		 * First slen words: we use the input values directly, and apply
		 * inverse NTT as we go.
		 */
		for (u = 0; u < slen; u++) {
			int p;
			int p0i;
			int R2;
			int v;
			int x;
			p = FalconSmallPrimeList.PRIMES[u].p;
			p0i = Modp_ninv31(p);
			R2 = unchecked((int)(ModPR2(unchecked((uint)(p)), unchecked((uint)(p0i)))));
			ModPMkgm2((uint[])(object)(srcdata_), gm, (uint[])(object)(srcdata_), igm, logn, unchecked((uint)(FalconSmallPrimeList.PRIMES[u].g)), unchecked((uint)(p)), unchecked((uint)(p0i)));
			for (v = 0, x = fs + u; v < n; v++, x += slen) {
				srcdata_[t1 + v] = srcdata_[x];
			}
			if (in_ntt == 0) {
				ModPNtt2((uint[])(object)(srcdata_), t1, (uint[])(object)(srcdata_), gm, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
			}
			for (v = 0, x = fd + u; v < hn; v++, x += tlen) {
				int w0;
				int w1;
				w0 = srcdata_[t1 + (v << 1)];
				w1 = srcdata_[t1 + (v << 1) + 1];
				srcdata_[x] = unchecked((int)(ModPMontyMul(unchecked((uint)(unchecked((int)(ModPMontyMul(unchecked((uint)(w0)), unchecked((uint)(w1)), unchecked((uint)(p)), unchecked((uint)(p0i))))))), unchecked((uint)(R2)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
			}
			if (in_ntt != 0) {
				Modp_iNTT2_ext(srcdata_, fs + u, slen, srcdata_, igm, logn, p, p0i);
			}
			for (v = 0, x = gs + u; v < n; v++, x += slen) {
				srcdata_[t1 + v] = srcdata_[x];
			}
			if (in_ntt == 0) {
				ModPNtt2((uint[])(object)(srcdata_), t1, (uint[])(object)(srcdata_), gm, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
			}
			for (v = 0, x = gd + u; v < hn; v++, x += tlen) {
				int w0;
				int w1;
				w0 = srcdata_[t1 + (v << 1)];
				w1 = srcdata_[t1 + (v << 1) + 1];
				srcdata_[x] = unchecked((int)(ModPMontyMul(unchecked((uint)(unchecked((int)(ModPMontyMul(unchecked((uint)(w0)), unchecked((uint)(w1)), unchecked((uint)(p)), unchecked((uint)(p0i))))))), unchecked((uint)(R2)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
			}
			if (in_ntt != 0) {
				Modp_iNTT2_ext(srcdata_, gs + u, slen, srcdata_, igm, logn, p, p0i);
			}
			if (out_ntt == 0) {
				Modp_iNTT2_ext(srcdata_, fd + u, tlen, srcdata_, igm, logn - 1, p, p0i);
				Modp_iNTT2_ext(srcdata_, gd + u, tlen, srcdata_, igm, logn - 1, p, p0i);
			}
		}
		/*
		 * Since the fs and gs words have been de-NTTized, we can use the
		 * CRT to rebuild the values.
		 */
		zint_rebuild_CRT(srcdata_, fs, slen, slen, n, 1, srcdata_, gm);
		zint_rebuild_CRT(srcdata_, gs, slen, slen, n, 1, srcdata_, gm);
		/*
		 * Remaining words: use modular reductions to extract the values.
		 */
		for (u = slen; u < tlen; u++) {
			int p;
			int p0i;
			int R2;
			int Rx;
			int v;
			int x;
			p = FalconSmallPrimeList.PRIMES[u].p;
			p0i = Modp_ninv31(p);
			R2 = unchecked((int)(ModPR2(unchecked((uint)(p)), unchecked((uint)(p0i)))));
			Rx = unchecked((int)(ModPRx(unchecked((uint)(slen)), unchecked((uint)(p)), unchecked((uint)(p0i)), unchecked((uint)(R2)))));
			ModPMkgm2((uint[])(object)(srcdata_), gm, (uint[])(object)(srcdata_), igm, logn, unchecked((uint)(FalconSmallPrimeList.PRIMES[u].g)), unchecked((uint)(p)), unchecked((uint)(p0i)));
			for (v = 0, x = fs; v < n; v++, x += slen) {
				srcdata_[t1 + v] = unchecked((int)(zint_mod_small_signed((uint[])(object)(srcdata_), x, slen, unchecked((uint)(p)), unchecked((uint)(p0i)), unchecked((uint)(R2)), unchecked((uint)(Rx)))));
			}
			ModPNtt2((uint[])(object)(srcdata_), t1, (uint[])(object)(srcdata_), gm, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
			for (v = 0, x = fd + u; v < hn; v++, x += tlen) {
				int w0;
				int w1;
				w0 = srcdata_[t1 + (v << 1)];
				w1 = srcdata_[t1 + (v << 1) + 1];
				srcdata_[x] = unchecked((int)(ModPMontyMul(unchecked((uint)(unchecked((int)(ModPMontyMul(unchecked((uint)(w0)), unchecked((uint)(w1)), unchecked((uint)(p)), unchecked((uint)(p0i))))))), unchecked((uint)(R2)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
			}
			for (v = 0, x = gs; v < n; v++, x += slen) {
				srcdata_[t1 + v] = unchecked((int)(zint_mod_small_signed((uint[])(object)(srcdata_), x, slen, unchecked((uint)(p)), unchecked((uint)(p0i)), unchecked((uint)(R2)), unchecked((uint)(Rx)))));
			}
			ModPNtt2((uint[])(object)(srcdata_), t1, (uint[])(object)(srcdata_), gm, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
			for (v = 0, x = gd + u; v < hn; v++, x += tlen) {
				int w0;
				int w1;
				w0 = srcdata_[t1 + (v << 1)];
				w1 = srcdata_[t1 + (v << 1) + 1];
				srcdata_[x] = unchecked((int)(ModPMontyMul(unchecked((uint)(unchecked((int)(ModPMontyMul(unchecked((uint)(w0)), unchecked((uint)(w1)), unchecked((uint)(p)), unchecked((uint)(p0i))))))), unchecked((uint)(R2)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
			}
			if (out_ntt == 0) {
				Modp_iNTT2_ext(srcdata_, fd + u, tlen, srcdata_, igm, logn - 1, p, p0i);
				Modp_iNTT2_ext(srcdata_, gd + u, tlen, srcdata_, igm, logn - 1, p, p0i);
			}
		}
	}

	/* d values are stored in the data[] array, at slen words per integer.
	 *
	 * Conditions:
	 *   0 <= depth <= logn
	 *
	 * Space use in data[]: enough room for any two successive values (f', g',
	 * f and g).
	 */
	private static void make_fg(int[] srcdata, int data, byte[] srcf, byte[] srcg, int logn, int depth, int out_ntt) {
		int n;
		int u;
		int ft;
		int gt;
		int p0;
		int d;
		n = Mkn(logn);
		ft = data;
		gt = ft + n;
		p0 = FalconSmallPrimeList.PRIMES[0].p;
		for (u = 0; u < n; u++) {
			srcdata[ft + u] = unchecked((int)(ModPSet((sbyte)srcf[u], unchecked((uint)(p0)))));
			srcdata[gt + u] = unchecked((int)(ModPSet((sbyte)srcg[u], unchecked((uint)(p0)))));
		}
		if (depth == 0 && out_ntt != 0) {
			int gm;
			int igm;
			int p;
			int p0i;
			p = FalconSmallPrimeList.PRIMES[0].p;
			p0i = Modp_ninv31(p);
			gm = gt + n;
			igm = gm + n;
			ModPMkgm2((uint[])(object)(srcdata), gm, (uint[])(object)(srcdata), igm, logn, unchecked((uint)(FalconSmallPrimeList.PRIMES[0].g)), unchecked((uint)(p)), unchecked((uint)(p0i)));
			ModPNtt2((uint[])(object)(srcdata), ft, (uint[])(object)(srcdata), gm, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
			ModPNtt2((uint[])(object)(srcdata), gt, (uint[])(object)(srcdata), gm, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
			return;
		}
		for (d = 0; d < depth; d++) {
			make_fg_step((uint[])(object)(srcdata), data, logn - d, d, d != 0 ? 1 : 0, ((d + 1) < depth || out_ntt != 0) ? 1 : 0);
		}
	}

	/*
	 * Solving the NTRU equation, deepest level: compute the resultants of
	 * f and g with X^N+1, and use binary GCD. The F and G values are
	 * returned in tmp[].
	 *
	 * Returned value: 1 on success, 0 on error.
	 */
	private static int SolveNtruDeepest(int logn_top, byte[] srcf, byte[] srcg, int[] srctmp) {
		int len;
		int Fp;
		int Gp;
		int fp;
		int gp;
		int t1;
		int q;
		//FalconSmallPrime[] primes;
		len = MaxBLSmall[logn_top];
		//primes = this.primes.PRIMES;
		Fp = 0;
		Gp = Fp + len;
		fp = Gp + len;
		gp = fp + len;
		t1 = gp + len;
		make_fg(srctmp, fp, srcf, srcg, logn_top, logn_top, 0);
		/*
		 * We use the CRT to rebuild the resultants as big integers.
		 * There are two such big integers. The resultants are always
		 * nonnegative.
		 */
		zint_rebuild_CRT(srctmp, fp, len, len, 2, 0, srctmp, t1);
		/*
		 * Apply the binary GCD. The zint_bezout() function works only
		 * if both inputs are odd.
		 *
		 * We can test on the result and return 0 because that would
		 * imply failure of the NTRU solving equation, and the (f,g)
		 * values will be abandoned in that case.
		 */
		if (zint_bezout((uint[])(object)(srctmp), Gp, (uint[])(object)(srctmp), Fp, (uint[])(object)(srctmp), fp, (uint[])(object)(srctmp), gp, len, (uint[])(object)(srctmp), t1) == 0) {
			return 0;
		}
		/*
		 * Multiply the two values by the target value q. Values must
		 * fit in the destination arrays.
		 * We can again test on the returned words: a non-zero output
		 * of zint_mul_small() means that we exceeded our array
		 * capacity, and that implies failure and rejection of (f,g).
		 */
		q = 12289;
		if (unchecked((int)(zint_mul_small((uint[])(object)(srctmp), Fp, len, unchecked((uint)(q))))) != 0 || unchecked((int)(zint_mul_small((uint[])(object)(srctmp), Gp, len, unchecked((uint)(q))))) != 0) {
			return 0;
		}
		return 1;
	}

	/*
	 * Solving the NTRU equation, intermediate level. Upon entry, the F and G
	 * from the previous level should be in the tmp[] array.
	 * This function MAY be invoked for the top-level (in which case depth = 0).
	 *
	 * Returned value: 1 on success, 0 on error.
	 */
	private static int SolveNtruIntermediate(int logn_top, byte[] srcf, byte[] srcg, int depth, int[] srctmp, double[] fprBuf, int[] kBuf) {
		/*
		 * In this function, 'logn' is the log2 of the degree for
		 * this step. If N = 2^logn, then:
		 *  - the F and G values already in fk->tmp (from the deeper
		 *    levels) have degree N/2;
		 *  - this function should return F and G of degree N.
		 */
		int logn;
		int n;
		int hn;
		int slen;
		int dlen;
		int llen;
		int rlen;
		int FGlen;
		int u;
		int Fd;
		int Gd;
		int Ft;
		int Gt;
		int ft;
		int gt;
		int t1;
		// rt1..rt5 are offsets into the caller-supplied fprBuf scratch,
		// so the recursion does not re-allocate these doubles per call.
		// rt1..rt4 are size n; rt5 is size n/2.
		int rt1;
		int rt2;
		int rt3;
		int rt4;
		int rt5;
		int scale_fg;
		int minbl_fg;
		int maxbl_fg;
		int maxbl_FG;
		int scale_k;
		int x;
		int y;
		// k is the caller-supplied kBuf scratch (size n).
		int[] k;
		//FalconSmallPrime[] primes;
		logn = logn_top - depth;
		n = 1 << logn;
		hn = n >> 1;
		/*
		 * slen = size for our input f and g; also size of the reduced
		 *        F and G we return (degree N)
		 *
		 * dlen = size of the F and G obtained from the deeper level
		 *        (degree N/2 or N/3)
		 *
		 * llen = size for intermediary F and G before reduction (degree N)
		 *
		 * We build our non-reduced F and G as two independent halves each,
		 * of degree N/2 (F = F0 + X*F1, G = G0 + X*G1).
		 */
		slen = MaxBLSmall[depth];
		dlen = MaxBLSmall[depth + 1];
		llen = MaxBLLARGE[depth];
		//primes = this.primes.PRIMES;
		/*
		 * Fd and Gd are the F and G from the deeper level.
		 */
		Fd = 0;
		Gd = Fd + dlen * hn;
		/*
		 * Compute the input f and g for this level. Note that we get f
		 * and g in RNS + NTT representation.
		 */
		ft = Gd + dlen * hn;
		make_fg(srctmp, ft, srcf, srcg, logn_top, depth, 1);
		/*
		 * Move the newly computed f and g to make room for our candidate
		 * F and G (unreduced).
		 */
		Ft = 0;
		Gt = Ft + n * llen;
		t1 = Gt + n * llen;
		//        memmove(t1, ft, 2 * n * slen * sizeof *ft);
		int tmp = n * slen;
		JavaSystem.Arraycopy(srctmp, ft, srctmp, t1, tmp + tmp);
		ft = t1;
		gt = ft + tmp;
		t1 = gt + tmp;
		/*
		 * Move Fd and Gd _after_ f and g.
		 */
		//        memmove(t1, Fd, 2 * hn * dlen * sizeof *Fd);
		tmp = hn * dlen;
		JavaSystem.Arraycopy(srctmp, Fd, srctmp, t1, tmp + tmp);
		Fd = t1;
		Gd = Fd + tmp;
		/*
		 * We reduce Fd and Gd modulo all the small primes we will need,
		 * and store the values in Ft and Gt (only n/2 values in each).
		 */
		for (u = 0; u < llen; u++) {
			int p;
			int p0i;
			int R2;
			int Rx;
			int v;
			int xs;
			int ys;
			int xd;
			int yd;
			p = FalconSmallPrimeList.PRIMES[u].p;
			p0i = Modp_ninv31(p);
			R2 = unchecked((int)(ModPR2(unchecked((uint)(p)), unchecked((uint)(p0i)))));
			Rx = unchecked((int)(ModPRx(unchecked((uint)(dlen)), unchecked((uint)(p)), unchecked((uint)(p0i)), unchecked((uint)(R2)))));
			for (v = 0, xs = Fd, ys = Gd, xd = Ft + u, yd = Gt + u; v < hn; v++, xs += dlen, ys += dlen, xd += llen, yd += llen) {
				srctmp[xd] = unchecked((int)(zint_mod_small_signed((uint[])(object)(srctmp), xs, dlen, unchecked((uint)(p)), unchecked((uint)(p0i)), unchecked((uint)(R2)), unchecked((uint)(Rx)))));
				srctmp[yd] = unchecked((int)(zint_mod_small_signed((uint[])(object)(srctmp), ys, dlen, unchecked((uint)(p)), unchecked((uint)(p0i)), unchecked((uint)(R2)), unchecked((uint)(Rx)))));
			}
		}
		/*
		 * We do not need Fd and Gd after that point.
		 */
		/*
		 * Compute our F and G modulo sufficiently many small primes.
		 */
		for (u = 0; u < llen; u++) {
			int p;
			int p0i;
			int R2;
			int gm;
			int igm;
			int fx;
			int gx;
			int Fp;
			int Gp;
			int v;
			/*
			 * All computations are done modulo p.
			 */
			p = FalconSmallPrimeList.PRIMES[u].p;
			p0i = Modp_ninv31(p);
			R2 = unchecked((int)(ModPR2(unchecked((uint)(p)), unchecked((uint)(p0i)))));
			/*
			 * If we processed slen words, then f and g have been
			 * de-NTTized, and are in RNS; we can rebuild them.
			 */
			if (u == slen) {
				zint_rebuild_CRT(srctmp, ft, slen, slen, n, 1, srctmp, t1);
				zint_rebuild_CRT(srctmp, gt, slen, slen, n, 1, srctmp, t1);
			}
			gm = t1;
			igm = gm + n;
			fx = igm + n;
			gx = fx + n;
			ModPMkgm2((uint[])(object)(srctmp), gm, (uint[])(object)(srctmp), igm, logn, unchecked((uint)(FalconSmallPrimeList.PRIMES[u].g)), unchecked((uint)(p)), unchecked((uint)(p0i)));
			if (u < slen) {
				for (v = 0, x = ft + u, y = gt + u; v < n; v++, x += slen, y += slen) {
					srctmp[fx + v] = srctmp[x];
					srctmp[gx + v] = srctmp[y];
				}
				Modp_iNTT2_ext(srctmp, ft + u, slen, srctmp, igm, logn, p, p0i);
				Modp_iNTT2_ext(srctmp, gt + u, slen, srctmp, igm, logn, p, p0i);
			}
			else {
				int Rx;
				Rx = unchecked((int)(ModPRx(unchecked((uint)(slen)), unchecked((uint)(p)), unchecked((uint)(p0i)), unchecked((uint)(R2)))));
				for (v = 0, x = ft, y = gt; v < n; v++, x += slen, y += slen) {
					srctmp[fx + v] = unchecked((int)(zint_mod_small_signed((uint[])(object)(srctmp), x, slen, unchecked((uint)(p)), unchecked((uint)(p0i)), unchecked((uint)(R2)), unchecked((uint)(Rx)))));
					srctmp[gx + v] = unchecked((int)(zint_mod_small_signed((uint[])(object)(srctmp), y, slen, unchecked((uint)(p)), unchecked((uint)(p0i)), unchecked((uint)(R2)), unchecked((uint)(Rx)))));
				}
				ModPNtt2((uint[])(object)(srctmp), fx, (uint[])(object)(srctmp), gm, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
				ModPNtt2((uint[])(object)(srctmp), gx, (uint[])(object)(srctmp), gm, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
			}
			/*
			 * Get F' and G' modulo p and in NTT representation
			 * (they have degree n/2). These values were computed in
			 * a previous step, and stored in Ft and Gt.
			 */
			Fp = gx + n;
			Gp = Fp + hn;
			for (v = 0, x = Ft + u, y = Gt + u; v < hn; v++, x += llen, y += llen) {
				srctmp[Fp + v] = srctmp[x];
				srctmp[Gp + v] = srctmp[y];
			}
			ModPNtt2((uint[])(object)(srctmp), Fp, (uint[])(object)(srctmp), gm, logn - 1, unchecked((uint)(p)), unchecked((uint)(p0i)));
			ModPNtt2((uint[])(object)(srctmp), Gp, (uint[])(object)(srctmp), gm, logn - 1, unchecked((uint)(p)), unchecked((uint)(p0i)));
			/*
			 * Compute our F and G modulo p.
			 *
			 * General case:
			 *
			 *   we divide degree by d = 2 or 3
			 *   f'(x^d) = N(f)(x^d) = f * adj(f)
			 *   g'(x^d) = N(g)(x^d) = g * adj(g)
			 *   f'*G' - g'*F' = q
			 *   F = F'(x^d) * adj(g)
			 *   G = G'(x^d) * adj(f)
			 *
			 * We compute things in the NTT. We group roots of phi
			 * such that all roots x in a group share the same x^d.
			 * If the roots in a group are x_1, x_2... x_d, then:
			 *
			 *   N(f)(x_1^d) = f(x_1)*f(x_2)*...*f(x_d)
			 *
			 * Thus, we have:
			 *
			 *   G(x_1) = f(x_2)*f(x_3)*...*f(x_d)*G'(x_1^d)
			 *   G(x_2) = f(x_1)*f(x_3)*...*f(x_d)*G'(x_1^d)
			 *   ...
			 *   G(x_d) = f(x_1)*f(x_2)*...*f(x_{d-1})*G'(x_1^d)
			 *
			 * In all cases, we can thus compute F and G in NTT
			 * representation by a few simple multiplications.
			 * Moreover, in our chosen NTT representation, roots
			 * from the same group are consecutive in RAM.
			 */
			for (v = 0, x = Ft + u, y = Gt + u; v < hn; v++, x += (llen << 1), y += (llen << 1)) {
				int ftA;
				int ftB;
				int gtA;
				int gtB;
				int mFp;
				int mGp;
				ftA = srctmp[fx + (v << 1)];
				ftB = srctmp[fx + (v << 1) + 1];
				gtA = srctmp[gx + (v << 1)];
				gtB = srctmp[gx + (v << 1) + 1];
				mFp = unchecked((int)(ModPMontyMul(unchecked((uint)(srctmp[Fp + v])), unchecked((uint)(R2)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
				mGp = unchecked((int)(ModPMontyMul(unchecked((uint)(srctmp[Gp + v])), unchecked((uint)(R2)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
				srctmp[x] = unchecked((int)(ModPMontyMul(unchecked((uint)(gtB)), unchecked((uint)(mFp)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
				srctmp[x + llen] = unchecked((int)(ModPMontyMul(unchecked((uint)(gtA)), unchecked((uint)(mFp)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
				srctmp[y] = unchecked((int)(ModPMontyMul(unchecked((uint)(ftB)), unchecked((uint)(mGp)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
				srctmp[y + llen] = unchecked((int)(ModPMontyMul(unchecked((uint)(ftA)), unchecked((uint)(mGp)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
			}
			Modp_iNTT2_ext(srctmp, Ft + u, llen, srctmp, igm, logn, p, p0i);
			Modp_iNTT2_ext(srctmp, Gt + u, llen, srctmp, igm, logn, p, p0i);
		}
		/*
		 * Rebuild F and G with the CRT.
		 */
		zint_rebuild_CRT(srctmp, Ft, llen, llen, n, 1, srctmp, t1);
		zint_rebuild_CRT(srctmp, Gt, llen, llen, n, 1, srctmp, t1);
		/*
		 * At that point, Ft, Gt, ft and gt are consecutive in RAM (in that
		 * order).
		 */
		/*
		 * Apply Babai reduction to bring back F and G to size slen.
		 *
		 * We use the FFT to compute successive approximations of the
		 * reduction coefficient. We first isolate the top bits of
		 * the coefficients of f and g, and convert them to floating
		 * point; with the FFT, we compute adj(f), adj(g), and
		 * 1/(f*adj(f)+g*adj(g)).
		 *
		 * Then, we repeatedly apply the following:
		 *
		 *   - Get the top bits of the coefficients of F and G into
		 *     floating point, and use the FFT to compute:
		 *        (F*adj(f)+G*adj(g))/(f*adj(f)+g*adj(g))
		 *
		 *   - Convert back that value into normal representation, and
		 *     round it to the nearest integers, yielding a polynomial k.
		 *     Proper scaling is applied to f, g, F and G so that the
		 *     coefficients fit on 32 bits (signed).
		 *
		 *   - Subtract k*f from F and k*g from G.
		 *
		 * Under normal conditions, this process reduces the size of F
		 * and G by some bits at each iteration. For constant-time
		 * operation, we do not want to measure the actual length of
		 * F and G; instead, we do the following:
		 *
		 *   - f and g are converted to floating-point, with some scaling
		 *     if necessary to keep values in the representable range.
		 *
		 *   - For each iteration, we _assume_ a maximum size for F and G,
		 *     and use the values at that size. If we overreach, then
		 *     we get zeros, which is harmless: the resulting coefficients
		 *     of k will be 0 and the value won't be reduced.
		 *
		 *   - We conservatively assume that F and G will be reduced by
		 *     at least 25 bits at each iteration.
		 *
		 * Even when reaching the bottom of the reduction, reduction
		 * coefficient will remain low. If it goes out-of-range, then
		 * something wrong occurred and the whole NTRU solving fails.
		 */
		/*
		 * Memory layout:
		 *  - We need to compute and keep adj(f), adj(g), and
		 *    1/(f*adj(f)+g*adj(g)) (sizes N, N and N/2 fp numbers,
		 *    respectively).
		 *  - At each iteration we need two extra fp buffer (N fp values),
		 *    and produce a k (N 32-bit words). k will be shared with one
		 *    of the fp buffers.
		 *  - To compute k*f and k*g efficiently (with the NTT), we need
		 *    some extra room; we reuse the space of the temporary buffers.
		 *
		 * Arrays of 'fpr' are obtained from the temporary array itself.
		 * We ensure that the base is at a properly aligned offset (the
		 * source array tmp[] is supposed to be already aligned).
		 */
		// Carve the 5 FFT regions out of the persistent fprBuf scratch.
		// rt1..rt4 each occupy n doubles; rt5 occupies n/2 doubles.
		rt1 = 0;
		rt2 = rt1 + n;
		rt3 = rt2 + n;
		rt4 = rt3 + n;
		rt5 = rt4 + n;
		k = kBuf;
		/*
		 * Get f and g into rt3 and rt4 as floating-point approximations.
		 *
		 * We need to "scale down" the floating-point representation of
		 * coefficients when they are too big. We want to keep the value
		 * below 2^310 or so. Thus, when values are larger than 10 words,
		 * we consider only the top 10 words. Array lengths have been
		 * computed so that average maximum length will fall in the
		 * middle or the upper half of these top 10 words.
		 */
		rlen = JavaMath.Min(slen, 10);
		poly_big_to_fp(fprBuf, rt3, srctmp, ft + slen - rlen, rlen, slen, logn);
		poly_big_to_fp(fprBuf, rt4, srctmp, gt + slen - rlen, rlen, slen, logn);
		/*
		 * Values in rt3 and rt4 are downscaled by 2^(scale_fg).
		 */
		scale_fg = 31 * (slen - rlen);
		/*
		 * Estimated boundaries for the maximum size (in bits) of the
		 * coefficients of (f,g). We use the measured average, and
		 * allow for a deviation of at most six times the standard
		 * deviation.
		 */
		minbl_fg = BitLengthAvg[depth] - 6 * BitLengthStd[depth];
		maxbl_fg = BitLengthAvg[depth] + 6 * BitLengthStd[depth];
		/*
		 * Compute 1/(f*adj(f)+g*adj(g)) in rt5. We also keep adj(f)
		 * and adj(g) in rt3 and rt4, respectively.
		 */
		FalconFft.Fft(fprBuf, rt3, logn);
		FalconFft.Fft(fprBuf, rt4, logn);
		FalconFft.PolyInvNorm2Fft(fprBuf, rt5, fprBuf, rt3, fprBuf, rt4, logn);
		FalconFft.PolyAdjFft(fprBuf, rt3, logn);
		FalconFft.PolyAdjFft(fprBuf, rt4, logn);
		/*
		 * Reduce F and G repeatedly.
		 *
		 * The expected maximum bit length of coefficients of F and G
		 * is kept in maxbl_FG, with the corresponding word length in
		 * FGlen.
		 */
		FGlen = llen;
		maxbl_FG = 31 * llen;
		/*
		 * Each reduction operation computes the reduction polynomial
		 * "k". We need that polynomial to have coefficients that fit
		 * on 32-bit signed integers, with some scaling; thus, we use
		 * a descending sequence of scaling values, down to zero.
		 *
		 * The size of the coefficients of k is (roughly) the difference
		 * between the size of the coefficients of (F,G) and the size
		 * of the coefficients of (f,g). Thus, the maximum size of the
		 * coefficients of k is, at the start, maxbl_FG - minbl_fg;
		 * this is our starting scale value for k.
		 *
		 * We need to estimate the size of (F,G) during the execution of
		 * the algorithm; we are allowed some overestimation but not too
		 * much (poly_big_to_fp() uses a 310-bit window). Generally
		 * speaking, after applying a reduction with k scaled to
		 * scale_k, the size of (F,G) will be size(f,g) + scale_k + dd,
		 * where 'dd' is a few bits to account for the fact that the
		 * reduction is never perfect (intuitively, dd is on the order
		 * of sqrt(N), so at most 5 bits; we here allow for 10 extra
		 * bits).
		 *
		 * The size of (f,g) is not known exactly, but maxbl_fg is an
		 * upper bound.
		 */
		scale_k = maxbl_FG - minbl_fg;
		for (; ; ) {
			int scale_FG;
			int dc;
			int new_maxbl_FG;
			int scl;
			int sch;
			double pdc;
			double pt;
			/*
			 * Convert current F and G into floating-point. We apply
			 * scaling if the current length is more than 10 words.
			 */
			rlen = JavaMath.Min(FGlen, 10);
			scale_FG = 31 * (FGlen - rlen);
			poly_big_to_fp(fprBuf, rt1, srctmp, Ft + FGlen - rlen, rlen, llen, logn);
			poly_big_to_fp(fprBuf, rt2, srctmp, Gt + FGlen - rlen, rlen, llen, logn);
			/*
			 * Compute (F*adj(f)+G*adj(g))/(f*adj(f)+g*adj(g)) in rt2.
			 */
			FalconFft.Fft(fprBuf, rt1, logn);
			FalconFft.Fft(fprBuf, rt2, logn);
			FalconFft.PolyMulFft(fprBuf, rt1, fprBuf, rt3, logn);
			FalconFft.PolyMulFft(fprBuf, rt2, fprBuf, rt4, logn);
			FalconFft.PolyAdd(fprBuf, rt2, fprBuf, rt1, logn);
			FalconFft.PolyMulAutoAdjFft(fprBuf, rt2, fprBuf, rt5, logn);
			FalconFft.IFFT(fprBuf, rt2, logn);
			/*
			 * (f,g) are scaled by 'scale_fg', meaning that the
			 * numbers in rt3/rt4 should be multiplied by 2^(scale_fg)
			 * to have their true mathematical value.
			 *
			 * (F,G) are similarly scaled by 'scale_FG'. Therefore,
			 * the value we computed in rt2 is scaled by
			 * 'scale_FG-scale_fg'.
			 *
			 * We want that value to be scaled by 'scale_k', hence we
			 * apply a corrective scaling. After scaling, the values
			 * should fit in -2^31-1..+2^31-1.
			 */
			dc = scale_k - scale_FG + scale_fg;
			/*
			 * We will need to multiply values by 2^(-dc). The value
			 * 'dc' is not secret, so we can compute 2^(-dc) with a
			 * non-constant-time process.
			 * (We could use ldexp(), but we prefer to avoid any
			 * dependency on libm. When using FP emulation, we could
			 * use our fpr_ldexp(), which is constant-time.)
			 */
			if (dc < 0) {
				dc = -dc;
				pt = FprEngine.FprTwo;
			}
			else {
				pt = FprEngine.FprOneHalf;
			}
			pdc = FprEngine.FprOne;
			while (dc != 0) {
				if ((dc & 1) != 0) {
					pdc = pdc * pt;
				}
				dc >>= 1;
				pt *= pt;
			}
			for (u = 0; u < n; u++) {
				double xv = fprBuf[rt2 + u] * pdc;
				/*
				 * Sometimes the values can be out-of-bounds if
				 * the algorithm fails; we must not call
				 * fpr_rint() (and cast to int32_t) if the value
				 * is not in-bounds. Note that the test does not
				 * break constant-time discipline, since any
				 * failure here implies that we discard the current
				 * secret key (f,g).
				 */
				if (FprEngine.fpr_mtwo31m1 >= xv || xv >= FprEngine.fpr_ptwo31m1) {
					return 0;
				}
				k[u] = (int)FprEngine.FprRInt(xv);
			}
			/*
			 * Values in k[] are integers. They really are scaled
			 * down by maxbl_FG - minbl_fg bits.
			 *
			 * If we are at low depth, then we use the NTT to
			 * compute k*f and k*g.
			 */
			sch = (scale_k / 31);
			scl = (scale_k % 31);
			if (depth <= DepthInt_FG) {
				poly_sub_scaled_ntt(srctmp, Ft, FGlen, llen, srctmp, ft, slen, slen, k, sch, scl, logn, srctmp, t1);
				poly_sub_scaled_ntt(srctmp, Gt, FGlen, llen, srctmp, gt, slen, slen, k, sch, scl, logn, srctmp, t1);
			}
			else {
				poly_sub_scaled(srctmp, Ft, FGlen, llen, srctmp, ft, slen, slen, k, sch, scl, logn);
				poly_sub_scaled(srctmp, Gt, FGlen, llen, srctmp, gt, slen, slen, k, sch, scl, logn);
			}
			/*
			 * We compute the new maximum size of (F,G), assuming that
			 * (f,g) has _maximal_ length (i.e. that reduction is
			 * "late" instead of "early". We also adjust FGlen
			 * accordingly.
			 */
			new_maxbl_FG = scale_k + maxbl_fg + 10;
			if (new_maxbl_FG < maxbl_FG) {
				maxbl_FG = new_maxbl_FG;
				if (FGlen * 31 >= maxbl_FG + 31) {
					FGlen--;
				}
			}
			/*
			 * We suppose that scaling down achieves a reduction by
			 * at least 25 bits per iteration. We stop when we have
			 * done the loop with an unscaled k.
			 */
			if (scale_k <= 0) {
				break;
			}
			scale_k -= 25;
			if (scale_k < 0) {
				scale_k = 0;
			}
		}
		/*
		 * If (F,G) length was lowered below 'slen', then we must take
		 * care to re-extend the sign.
		 */
		if (FGlen < slen) {
			for (u = 0; u < n; u++, Ft += llen, Gt += llen) {
				int v;
				int sw;
				sw = -(srctmp[Ft + FGlen - 1] >>> 30) >>> 1;
				for (v = FGlen; v < slen; v++) {
					srctmp[Ft + v] = sw;
				}
				sw = -(srctmp[Gt + FGlen - 1] >>> 30) >>> 1;
				for (v = FGlen; v < slen; v++) {
					srctmp[Gt + v] = sw;
				}
			}
		}
		/*
		 * Compress encoding of all values to 'slen' words (this is the
		 * expected output format).
		 */
		for (u = 0, x = 0, y = 0; u < (n << 1); u++, x += slen, y += llen) {
			//            memmove(x, y, slen * sizeof *y);
			JavaSystem.Arraycopy(srctmp, y, srctmp, x, slen);
		}
		return 1;
	}

	/*
	 * Solving the NTRU equation, binary case, depth = 1. Upon entry, the
	 * F and G from the previous level should be in the tmp[] array.
	 *
	 * Returned value: 1 on success, 0 on error.
	 */
	private static int SolveNtruBinaryDepth1(int logn_top, byte[] srcf, byte[] srcg, int[] srctmp, double[] fprBuf) {
		/*
		 * The first half of this function is a copy of the corresponding
		 * part in solve_NTRU_intermediate(), for the reconstruction of
		 * the unreduced F and G. The second half (Babai reduction) is
		 * done differently, because the unreduced F and G fit in 53 bits
		 * of precision, allowing a much simpler process with lower RAM
		 * usage.
		 */
		int depth;
		int logn;
		int n_top;
		int n;
		int hn;
		int slen;
		int dlen;
		int llen;
		int u;
		int Fd;
		int Gd;
		int Ft;
		int Gt;
		int ft;
		int gt;
		int t1;
		// rt1..rt6 are offsets into the caller-supplied fprBuf scratch.
		// rt1..rt5 are size n; rt6 is size n/2.
		int rt1;
		int rt2;
		int rt3;
		int rt4;
		int rt5;
		int rt6;
		int x;
		int y;
		depth = 1;
		n_top = 1 << logn_top;
		logn = logn_top - depth;
		n = 1 << logn;
		hn = n >> 1;
		/*
		 * Equations are:
		 *
		 *   f' = f0^2 - X^2*f1^2
		 *   g' = g0^2 - X^2*g1^2
		 *   F' and G' are a solution to f'G' - g'F' = q (from deeper levels)
		 *   F = F'*(g0 - X*g1)
		 *   G = G'*(f0 - X*f1)
		 *
		 * f0, f1, g0, g1, f', g', F' and G' are all "compressed" to
		 * degree N/2 (their odd-indexed coefficients are all zero).
		 */
		/*
		 * slen = size for our input f and g; also size of the reduced
		 *        F and G we return (degree N)
		 *
		 * dlen = size of the F and G obtained from the deeper level
		 *        (degree N/2)
		 *
		 * llen = size for intermediary F and G before reduction (degree N)
		 *
		 * We build our non-reduced F and G as two independent halves each,
		 * of degree N/2 (F = F0 + X*F1, G = G0 + X*G1).
		 */
		slen = MaxBLSmall[depth];
		dlen = MaxBLSmall[depth + 1];
		llen = MaxBLLARGE[depth];
		/*
		 * Fd and Gd are the F and G from the deeper level. Ft and Gt
		 * are the destination arrays for the unreduced F and G.
		 */
		Fd = 0;
		Gd = Fd + dlen * hn;
		Ft = Gd + dlen * hn;
		Gt = Ft + llen * n;
		/*
		 * We reduce Fd and Gd modulo all the small primes we will need,
		 * and store the values in Ft and Gt.
		 */
		for (u = 0; u < llen; u++) {
			int p;
			int p0i;
			int R2;
			int Rx;
			int v;
			int xs;
			int ys;
			int xd;
			int yd;
			p = FalconSmallPrimeList.PRIMES[u].p;
			p0i = Modp_ninv31(p);
			R2 = unchecked((int)(ModPR2(unchecked((uint)(p)), unchecked((uint)(p0i)))));
			Rx = unchecked((int)(ModPRx(unchecked((uint)(dlen)), unchecked((uint)(p)), unchecked((uint)(p0i)), unchecked((uint)(R2)))));
			for (v = 0, xs = Fd, ys = Gd, xd = Ft + u, yd = Gt + u; v < hn; v++, xs += dlen, ys += dlen, xd += llen, yd += llen) {
				srctmp[xd] = unchecked((int)(zint_mod_small_signed((uint[])(object)(srctmp), xs, dlen, unchecked((uint)(p)), unchecked((uint)(p0i)), unchecked((uint)(R2)), unchecked((uint)(Rx)))));
				srctmp[yd] = unchecked((int)(zint_mod_small_signed((uint[])(object)(srctmp), ys, dlen, unchecked((uint)(p)), unchecked((uint)(p0i)), unchecked((uint)(R2)), unchecked((uint)(Rx)))));
			}
		}
		/*
		 * Now Fd and Gd are not needed anymore; we can squeeze them out.
		 */
		//        memmove(tmp, Ft, llen * n * sizeof(uint32_t));
		JavaSystem.Arraycopy(srctmp, Ft, srctmp, 0, llen * n);
		Ft = 0;
		//        memmove(Ft + llen * n, Gt, llen * n * sizeof(uint32_t));
		JavaSystem.Arraycopy(srctmp, Gt, srctmp, Ft + llen * n, llen * n);
		Gt = Ft + llen * n;
		ft = Gt + llen * n;
		gt = ft + slen * n;
		t1 = gt + slen * n;
		/*
		 * Compute our F and G modulo sufficiently many small primes.
		 */
		for (u = 0; u < llen; u++) {
			int p;
			int p0i;
			int R2;
			int gm;
			int igm;
			int fx;
			int gx;
			int Fp;
			int Gp;
			int e;
			int v;
			/*
			 * All computations are done modulo p.
			 */
			p = FalconSmallPrimeList.PRIMES[u].p;
			p0i = Modp_ninv31(p);
			R2 = unchecked((int)(ModPR2(unchecked((uint)(p)), unchecked((uint)(p0i)))));
			/*
			 * We recompute things from the source f and g, of full
			 * degree. However, we will need only the n first elements
			 * of the inverse NTT table (igm); the call to modp_mkgm()
			 * below will fill n_top elements in igm[] (thus overflowing
			 * into fx[]) but later code will overwrite these extra
			 * elements.
			 */
			gm = t1;
			igm = gm + n_top;
			fx = igm + n;
			gx = fx + n_top;
			ModPMkgm2((uint[])(object)(srctmp), gm, (uint[])(object)(srctmp), igm, logn_top, unchecked((uint)(FalconSmallPrimeList.PRIMES[u].g)), unchecked((uint)(p)), unchecked((uint)(p0i)));
			/*
			 * Set ft and gt to f and g modulo p, respectively.
			 */
			for (v = 0; v < n_top; v++) {
				srctmp[fx + v] = unchecked((int)(ModPSet((sbyte)srcf[v], unchecked((uint)(p)))));
				srctmp[gx + v] = unchecked((int)(ModPSet((sbyte)srcg[v], unchecked((uint)(p)))));
			}
			/*
			 * Convert to NTT and compute our f and g.
			 */
			ModPNtt2((uint[])(object)(srctmp), fx, (uint[])(object)(srctmp), gm, logn_top, unchecked((uint)(p)), unchecked((uint)(p0i)));
			ModPNtt2((uint[])(object)(srctmp), gx, (uint[])(object)(srctmp), gm, logn_top, unchecked((uint)(p)), unchecked((uint)(p0i)));
			for (e = logn_top; e > logn; e--) {
				ModPPolyRecRes((uint[])(object)(srctmp), fx, e, unchecked((uint)(p)), unchecked((uint)(p0i)), unchecked((uint)(R2)));
				ModPPolyRecRes((uint[])(object)(srctmp), gx, e, unchecked((uint)(p)), unchecked((uint)(p0i)), unchecked((uint)(R2)));
			}
			/*
			 * From that point onward, we only need tables for
			 * degree n, so we can save some space.
			 */
			//            if (depth > 0)
			//            { /* always true */
			//                memmove(gm + n, igm, n * sizeof *igm);
			JavaSystem.Arraycopy(srctmp, igm, srctmp, gm + n, n);
			igm = gm + n;
			//                memmove(igm + n, fx, n * sizeof *ft);
			JavaSystem.Arraycopy(srctmp, fx, srctmp, igm + n, n);
			fx = igm + n;
			//                memmove(fx + n, gx, n * sizeof *gt);
			JavaSystem.Arraycopy(srctmp, gx, srctmp, fx + n, n);
			gx = fx + n;
			//            }
			/*
			 * Get F' and G' modulo p and in NTT representation
			 * (they have degree n/2). These values were computed
			 * in a previous step, and stored in Ft and Gt.
			 */
			Fp = gx + n;
			Gp = Fp + hn;
			for (v = 0, x = Ft + u, y = Gt + u; v < hn; v++, x += llen, y += llen) {
				srctmp[Fp + v] = srctmp[x];
				srctmp[Gp + v] = srctmp[y];
			}
			ModPNtt2((uint[])(object)(srctmp), Fp, (uint[])(object)(srctmp), gm, logn - 1, unchecked((uint)(p)), unchecked((uint)(p0i)));
			ModPNtt2((uint[])(object)(srctmp), Gp, (uint[])(object)(srctmp), gm, logn - 1, unchecked((uint)(p)), unchecked((uint)(p0i)));
			/*
			 * Compute our F and G modulo p.
			 *
			 * Equations are:
			 *
			 *   f'(x^2) = N(f)(x^2) = f * adj(f)
			 *   g'(x^2) = N(g)(x^2) = g * adj(g)
			 *
			 *   f'*G' - g'*F' = q
			 *
			 *   F = F'(x^2) * adj(g)
			 *   G = G'(x^2) * adj(f)
			 *
			 * The NTT representation of f is f(w) for all w which
			 * are roots of phi. In the binary case, as well as in
			 * the ternary case for all depth except the deepest,
			 * these roots can be grouped in pairs (w,-w), and we
			 * then have:
			 *
			 *   f(w) = adj(f)(-w)
			 *   f(-w) = adj(f)(w)
			 *
			 * and w^2 is then a root for phi at the half-degree.
			 *
			 * At the deepest level in the ternary case, this still
			 * holds, in the following sense: the roots of x^2-x+1
			 * are (w,-w^2) (for w^3 = -1, and w != -1), and we
			 * have:
			 *
			 *   f(w) = adj(f)(-w^2)
			 *   f(-w^2) = adj(f)(w)
			 *
			 * In all case, we can thus compute F and G in NTT
			 * representation by a few simple multiplications.
			 * Moreover, the two roots for each pair are consecutive
			 * in our bit-reversal encoding.
			 */
			for (v = 0, x = Ft + u, y = Gt + u; v < hn; v++, x += (llen << 1), y += (llen << 1)) {
				int ftA;
				int ftB;
				int gtA;
				int gtB;
				int mFp;
				int mGp;
				ftA = srctmp[fx + (v << 1)];
				ftB = srctmp[fx + (v << 1) + 1];
				gtA = srctmp[gx + (v << 1)];
				gtB = srctmp[gx + (v << 1) + 1];
				mFp = unchecked((int)(ModPMontyMul(unchecked((uint)(srctmp[Fp + v])), unchecked((uint)(R2)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
				mGp = unchecked((int)(ModPMontyMul(unchecked((uint)(srctmp[Gp + v])), unchecked((uint)(R2)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
				srctmp[x] = unchecked((int)(ModPMontyMul(unchecked((uint)(gtB)), unchecked((uint)(mFp)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
				srctmp[x + llen] = unchecked((int)(ModPMontyMul(unchecked((uint)(gtA)), unchecked((uint)(mFp)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
				srctmp[y] = unchecked((int)(ModPMontyMul(unchecked((uint)(ftB)), unchecked((uint)(mGp)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
				srctmp[y + llen] = unchecked((int)(ModPMontyMul(unchecked((uint)(ftA)), unchecked((uint)(mGp)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
			}
			Modp_iNTT2_ext(srctmp, Ft + u, llen, srctmp, igm, logn, p, p0i);
			Modp_iNTT2_ext(srctmp, Gt + u, llen, srctmp, igm, logn, p, p0i);
			/*
			 * Also save ft and gt (only up to size slen).
			 */
			if (u < slen) {
				Modp_iNTT2(srctmp, fx, srctmp, igm, logn, p, p0i);
				Modp_iNTT2(srctmp, gx, srctmp, igm, logn, p, p0i);
				for (v = 0, x = ft + u, y = gt + u; v < n; v++, x += slen, y += slen) {
					srctmp[x] = srctmp[fx + v];
					srctmp[y] = srctmp[gx + v];
				}
			}
		}
		/*
		 * Rebuild f, g, F and G with the CRT. Note that the elements of F
		 * and G are consecutive, and thus can be rebuilt in a single
		 * loop; similarly, the elements of f and g are consecutive.
		 */
		zint_rebuild_CRT(srctmp, Ft, llen, llen, n << 1, 1, srctmp, t1);
		zint_rebuild_CRT(srctmp, ft, slen, slen, n << 1, 1, srctmp, t1);
		/*
		 * Here starts the Babai reduction, specialized for depth = 1.
		 *
		 * Candidates F and G (from Ft and Gt), and base f and g (ft and gt),
		 * are converted to floating point. There is no scaling, and a
		 * single pass is sufficient.
		 */
		/*
		 * Carve rt1..rt6 from the persistent fprBuf scratch.
		 * rt1..rt5 each size n; rt6 size n/2.
		 */
		rt1 = 0;
		rt2 = rt1 + n;
		rt3 = rt2 + n;
		rt4 = rt3 + n;
		rt5 = rt4 + n;
		rt6 = rt5 + n;
		/*
		 * Convert F and G into floating point (rt1 and rt2).
		 */
		poly_big_to_fp(fprBuf, rt1, srctmp, Ft, llen, llen, logn);
		poly_big_to_fp(fprBuf, rt2, srctmp, Gt, llen, llen, logn);
		/*
		 * Integer representation of F and G is no longer needed, we
		 * can remove it.
		 */
		//        memmove(tmp, ft, 2 * slen * n * sizeof *ft);
		JavaSystem.Arraycopy(srctmp, ft, srctmp, 0, 2 * slen * n);
		ft = 0;
		gt = ft + slen * n;
		/*
		 * Convert f and g into floating point (rt3 and rt4).
		 */
		poly_big_to_fp(fprBuf, rt3, srctmp, ft, slen, slen, logn);
		poly_big_to_fp(fprBuf, rt4, srctmp, gt, slen, slen, logn);
		/*
		 * We now have:
		 *   rt1 = F
		 *   rt2 = G
		 *   rt3 = f
		 *   rt4 = g
		 * in that order in RAM. We convert all of them to FFT.
		 */
		FalconFft.Fft(fprBuf, rt1, logn);
		FalconFft.Fft(fprBuf, rt2, logn);
		FalconFft.Fft(fprBuf, rt3, logn);
		FalconFft.Fft(fprBuf, rt4, logn);
		/*
		 * Compute:
		 *   rt5 = F*adj(f) + G*adj(g)
		 *   rt6 = 1 / (f*adj(f) + g*adj(g))
		 * (Note that rt6 is half-length.)
		 */
		FalconFft.PolyAddMulAdjFft(fprBuf, rt5, fprBuf, rt1, fprBuf, rt2, fprBuf, rt3, fprBuf, rt4, logn);
		FalconFft.PolyInvNorm2Fft(fprBuf, rt6, fprBuf, rt3, fprBuf, rt4, logn);
		/*
		 * Compute:
		 *   rt5 = (F*adj(f)+G*adj(g)) / (f*adj(f)+g*adj(g))
		 */
		FalconFft.PolyMulAutoAdjFft(fprBuf, rt5, fprBuf, rt6, logn);
		/*
		 * Compute k as the rounded version of rt5. Check that none of
		 * the values is larger than 2^63-1 (in absolute value)
		 * because that would make the fpr_rint() do something undefined;
		 * note that any out-of-bounds value here implies a failure and
		 * (f,g) will be discarded, so we can make a simple test.
		 */
		FalconFft.IFFT(fprBuf, rt5, logn);
		for (u = 0; u < n; u++) {
			double z;
			z = fprBuf[rt5 + u];
			if (z >= FprEngine.fpr_ptwo63m1 || FprEngine.fpr_mtwo63m1 >= z) {
				return 0;
			}
			fprBuf[rt5 + u] = FprEngine.FprRInt(z);
		}
		FalconFft.Fft(fprBuf, rt5, logn);
		/*
		 * Subtract k*f from F, and k*g from G.
		 */
		FalconFft.PolyMulFft(fprBuf, rt3, fprBuf, rt5, logn);
		FalconFft.PolyMulFft(fprBuf, rt4, fprBuf, rt5, logn);
		FalconFft.PolySub(fprBuf, rt1, fprBuf, rt3, logn);
		FalconFft.PolySub(fprBuf, rt2, fprBuf, rt4, logn);
		FalconFft.IFFT(fprBuf, rt1, logn);
		FalconFft.IFFT(fprBuf, rt2, logn);
		/*
		 * Convert back F and G to integers, and return.
		 */
		Gt = Ft + n;
		for (u = 0; u < n; u++) {
			srctmp[Ft + u] = (int)FprEngine.FprRInt(fprBuf[rt1 + u]);
			srctmp[Gt + u] = (int)FprEngine.FprRInt(fprBuf[rt2 + u]);
		}
		return 1;
	}

	/*
	 * Solving the NTRU equation, top level. Upon entry, the F and G
	 * from the previous level should be in the tmp[] array.
	 *
	 * Returned value: 1 on success, 0 on error.
	 */
	private static int SolveNtruBinaryDepth0(int logn, byte[] srcf, byte[] srcg, int[] srctmp, double[] fprBuf) {
		int n;
		int hn;
		int u;
		int p;
		int p0i;
		int R2;
		int Fp;
		int Gp;
		int t1;
		int t2;
		int t3;
		int t4;
		int t5;
		int gm;
		int igm;
		int ft;
		int gt;
		int rt1;
		int rt2;
		int rt3;
		n = 1 << logn;
		hn = n >> 1;
		/*
		 * Equations are:
		 *
		 *   f' = f0^2 - X^2*f1^2
		 *   g' = g0^2 - X^2*g1^2
		 *   F' and G' are a solution to f'G' - g'F' = q (from deeper levels)
		 *   F = F'*(g0 - X*g1)
		 *   G = G'*(f0 - X*f1)
		 *
		 * f0, f1, g0, g1, f', g', F' and G' are all "compressed" to
		 * degree N/2 (their odd-indexed coefficients are all zero).
		 *
		 * Everything should fit in 31-bit integers, hence we can just use
		 * the first small prime p = 2147473409.
		 */
		p = FalconSmallPrimeList.PRIMES[0].p;
		p0i = Modp_ninv31(p);
		R2 = unchecked((int)(ModPR2(unchecked((uint)(p)), unchecked((uint)(p0i)))));
		Fp = 0;
		Gp = Fp + hn;
		ft = Gp + hn;
		gt = ft + n;
		gm = gt + n;
		igm = gm + n;
		ModPMkgm2((uint[])(object)(srctmp), gm, (uint[])(object)(srctmp), igm, logn, unchecked((uint)(FalconSmallPrimeList.PRIMES[0].g)), unchecked((uint)(p)), unchecked((uint)(p0i)));
		/*
		 * Convert F' anf G' in NTT representation.
		 */
		for (u = 0; u < hn; u++) {
			srctmp[Fp + u] = unchecked((int)(ModPSet(zint_one_to_plain((uint[])(object)(srctmp), Fp + u), unchecked((uint)(p)))));
			srctmp[Gp + u] = unchecked((int)(ModPSet(zint_one_to_plain((uint[])(object)(srctmp), Gp + u), unchecked((uint)(p)))));
		}
		ModPNtt2((uint[])(object)(srctmp), Fp, (uint[])(object)(srctmp), gm, logn - 1, unchecked((uint)(p)), unchecked((uint)(p0i)));
		ModPNtt2((uint[])(object)(srctmp), Gp, (uint[])(object)(srctmp), gm, logn - 1, unchecked((uint)(p)), unchecked((uint)(p0i)));
		/*
		 * Load f and g and convert them to NTT representation.
		 */
		for (u = 0; u < n; u++) {
			srctmp[ft + u] = unchecked((int)(ModPSet((sbyte)srcf[u], unchecked((uint)(p)))));
			srctmp[gt + u] = unchecked((int)(ModPSet((sbyte)srcg[u], unchecked((uint)(p)))));
		}
		ModPNtt2((uint[])(object)(srctmp), ft, (uint[])(object)(srctmp), gm, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
		ModPNtt2((uint[])(object)(srctmp), gt, (uint[])(object)(srctmp), gm, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
		/*
		 * Build the unreduced F,G in ft and gt.
		 */
		for (u = 0; u < n; u += 2) {
			int ftA;
			int ftB;
			int gtA;
			int gtB;
			int mFp;
			int mGp;
			ftA = srctmp[ft + u];
			ftB = srctmp[ft + u + 1];
			gtA = srctmp[gt + u];
			gtB = srctmp[gt + u + 1];
			mFp = unchecked((int)(ModPMontyMul(unchecked((uint)(srctmp[Fp + (u >> 1)])), unchecked((uint)(R2)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
			mGp = unchecked((int)(ModPMontyMul(unchecked((uint)(srctmp[Gp + (u >> 1)])), unchecked((uint)(R2)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
			srctmp[ft + u] = unchecked((int)(ModPMontyMul(unchecked((uint)(gtB)), unchecked((uint)(mFp)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
			srctmp[ft + u + 1] = unchecked((int)(ModPMontyMul(unchecked((uint)(gtA)), unchecked((uint)(mFp)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
			srctmp[gt + u] = unchecked((int)(ModPMontyMul(unchecked((uint)(ftB)), unchecked((uint)(mGp)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
			srctmp[gt + u + 1] = unchecked((int)(ModPMontyMul(unchecked((uint)(ftA)), unchecked((uint)(mGp)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
		}
		Modp_iNTT2(srctmp, ft, srctmp, igm, logn, p, p0i);
		Modp_iNTT2(srctmp, gt, srctmp, igm, logn, p, p0i);
		Gp = Fp + n;
		t1 = Gp + n;
		//        memmove(Fp, ft, 2 * n * sizeof *ft);
		JavaSystem.Arraycopy(srctmp, ft, srctmp, Fp, 2 * n);
		/*
		 * We now need to apply the Babai reduction. At that point,
		 * we have F and G in two n-word arrays.
		 *
		 * We can compute F*adj(f)+G*adj(g) and f*adj(f)+g*adj(g)
		 * modulo p, using the NTT. We still move memory around in
		 * order to save RAM.
		 */
		t2 = t1 + n;
		t3 = t2 + n;
		t4 = t3 + n;
		t5 = t4 + n;
		/*
		 * Compute the NTT tables in t1 and t2. We do not keep t2
		 * (we'll recompute it later on).
		 */
		ModPMkgm2((uint[])(object)(srctmp), t1, (uint[])(object)(srctmp), t2, logn, unchecked((uint)(FalconSmallPrimeList.PRIMES[0].g)), unchecked((uint)(p)), unchecked((uint)(p0i)));
		/*
		 * Convert F and G to NTT.
		 */
		ModPNtt2((uint[])(object)(srctmp), Fp, (uint[])(object)(srctmp), t1, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
		ModPNtt2((uint[])(object)(srctmp), Gp, (uint[])(object)(srctmp), t1, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
		/*
		 * Load f and adj(f) in t4 and t5, and convert them to NTT
		 * representation.
		 */
		srctmp[t4] = srctmp[t5] = unchecked((int)(ModPSet((sbyte)srcf[0], unchecked((uint)(p)))));
		for (u = 1; u < n; u++) {
			srctmp[t4 + u] = unchecked((int)(ModPSet((sbyte)srcf[u], unchecked((uint)(p)))));
			srctmp[t5 + n - u] = unchecked((int)(ModPSet(-(sbyte)srcf[u], unchecked((uint)(p)))));
		}
		ModPNtt2((uint[])(object)(srctmp), t4, (uint[])(object)(srctmp), t1, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
		ModPNtt2((uint[])(object)(srctmp), t5, (uint[])(object)(srctmp), t1, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
		/*
		 * Compute F*adj(f) in t2, and f*adj(f) in t3.
		 */
		for (u = 0; u < n; u++) {
			int w;
			w = unchecked((int)(ModPMontyMul(unchecked((uint)(srctmp[t5 + u])), unchecked((uint)(R2)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
			srctmp[t2 + u] = unchecked((int)(ModPMontyMul(unchecked((uint)(w)), unchecked((uint)(srctmp[Fp + u])), unchecked((uint)(p)), unchecked((uint)(p0i)))));
			srctmp[t3 + u] = unchecked((int)(ModPMontyMul(unchecked((uint)(w)), unchecked((uint)(srctmp[t4 + u])), unchecked((uint)(p)), unchecked((uint)(p0i)))));
		}
		/*
		 * Load g and adj(g) in t4 and t5, and convert them to NTT
		 * representation.
		 */
		srctmp[t4] = srctmp[t5] = unchecked((int)(ModPSet((sbyte)srcg[0], unchecked((uint)(p)))));
		for (u = 1; u < n; u++) {
			srctmp[t4 + u] = unchecked((int)(ModPSet((sbyte)srcg[u], unchecked((uint)(p)))));
			srctmp[t5 + n - u] = unchecked((int)(ModPSet(-(sbyte)srcg[u], unchecked((uint)(p)))));
		}
		ModPNtt2((uint[])(object)(srctmp), t4, (uint[])(object)(srctmp), t1, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
		ModPNtt2((uint[])(object)(srctmp), t5, (uint[])(object)(srctmp), t1, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
		/*
		 * Add G*adj(g) to t2, and g*adj(g) to t3.
		 */
		for (u = 0; u < n; u++) {
			int w;
			w = unchecked((int)(ModPMontyMul(unchecked((uint)(srctmp[t5 + u])), unchecked((uint)(R2)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
			srctmp[t2 + u] = unchecked((int)(ModPAdd(unchecked((uint)(srctmp[t2 + u])), unchecked((uint)(unchecked((int)(ModPMontyMul(unchecked((uint)(w)), unchecked((uint)(srctmp[Gp + u])), unchecked((uint)(p)), unchecked((uint)(p0i))))))), unchecked((uint)(p)))));
			srctmp[t3 + u] = unchecked((int)(ModPAdd(unchecked((uint)(srctmp[t3 + u])), unchecked((uint)(unchecked((int)(ModPMontyMul(unchecked((uint)(w)), unchecked((uint)(srctmp[t4 + u])), unchecked((uint)(p)), unchecked((uint)(p0i))))))), unchecked((uint)(p)))));
		}
		/*
		 * Convert back t2 and t3 to normal representation (normalized
		 * around 0), and then
		 * move them to t1 and t2. We first need to recompute the
		 * inverse table for NTT.
		 */
		ModPMkgm2((uint[])(object)(srctmp), t1, (uint[])(object)(srctmp), t4, logn, unchecked((uint)(FalconSmallPrimeList.PRIMES[0].g)), unchecked((uint)(p)), unchecked((uint)(p0i)));
		Modp_iNTT2(srctmp, t2, srctmp, t4, logn, p, p0i);
		Modp_iNTT2(srctmp, t3, srctmp, t4, logn, p, p0i);
		// TODO fix binary_depth0 -> t1 value is wrong
		for (u = 0; u < n; u++) {
			srctmp[t1 + u] = ModPNorm(unchecked((uint)(srctmp[t2 + u])), unchecked((uint)(p)));
			srctmp[t2 + u] = ModPNorm(unchecked((uint)(srctmp[t3 + u])), unchecked((uint)(p)));
		}
		/*
		 * At that point, array contents are:
		 *
		 *   F (NTT representation) (Fp)
		 *   G (NTT representation) (Gp)
		 *   F*adj(f)+G*adj(g) (t1)
		 *   f*adj(f)+g*adj(g) (t2)
		 *
		 * We want to divide t1 by t2. The result is not integral; it
		 * must be rounded. We thus need to use the FFT.
		 */
		/*
		 * Get f*adj(f)+g*adj(g) in FFT representation. Since this
		 * polynomial is auto-adjoint, all its coordinates in FFT
		 * representation are actually real, so we can truncate off
		 * the imaginary parts.
		 */
		// rt1..rt3 are offsets into the caller-supplied fprBuf scratch.
		// fprBuf is sized in keygen() to at least 3*n (in fact 5*n) doubles.
		rt1 = 0;
		rt2 = rt1 + n;
		rt3 = rt2 + n;
		for (u = 0; u < n; u++) {
			fprBuf[rt3 + u] = srctmp[t2 + u];
		}
		FalconFft.Fft(fprBuf, rt3, logn);
		JavaSystem.Arraycopy(fprBuf, rt3, fprBuf, rt2, hn);
		/*
		 * Convert F*adj(f)+G*adj(g) in FFT representation.
		 */
		rt3 = rt2 + hn;
		for (u = 0; u < n; u++) {
			fprBuf[rt3 + u] = srctmp[t1 + u];
		}
		FalconFft.Fft(fprBuf, rt3, logn);
		/*
		 * Compute (F*adj(f)+G*adj(g))/(f*adj(f)+g*adj(g)) and get
		 * its rounded normal representation in t1.
		 */
		FalconFft.PolyDivAutoAdjFft(fprBuf, rt3, fprBuf, rt2, logn);
		FalconFft.IFFT(fprBuf, rt3, logn);
		for (u = 0; u < n; u++) {
			srctmp[t1 + u] = unchecked((int)(ModPSet((int)FprEngine.FprRInt(fprBuf[rt3 + u]), unchecked((uint)(p)))));
		}
		/*
		 * RAM contents are now:
		 *
		 *   F (NTT representation) (Fp)
		 *   G (NTT representation) (Gp)
		 *   k (t1)
		 *
		 * We want to compute F-k*f, and G-k*g.
		 */
		t2 = t1 + n;
		t3 = t2 + n;
		t4 = t3 + n;
		t5 = t4 + n;
		ModPMkgm2((uint[])(object)(srctmp), t2, (uint[])(object)(srctmp), t3, logn, unchecked((uint)(FalconSmallPrimeList.PRIMES[0].g)), unchecked((uint)(p)), unchecked((uint)(p0i)));
		for (u = 0; u < n; u++) {
			srctmp[t4 + u] = unchecked((int)(ModPSet((sbyte)srcf[u], unchecked((uint)(p)))));
			srctmp[t5 + u] = unchecked((int)(ModPSet((sbyte)srcg[u], unchecked((uint)(p)))));
		}
		ModPNtt2((uint[])(object)(srctmp), t1, (uint[])(object)(srctmp), t2, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
		ModPNtt2((uint[])(object)(srctmp), t4, (uint[])(object)(srctmp), t2, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
		ModPNtt2((uint[])(object)(srctmp), t5, (uint[])(object)(srctmp), t2, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
		for (u = 0; u < n; u++) {
			int kw;
			kw = unchecked((int)(ModPMontyMul(unchecked((uint)(srctmp[t1 + u])), unchecked((uint)(R2)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
			srctmp[Fp + u] = unchecked((int)(ModPSub(unchecked((uint)(srctmp[Fp + u])), unchecked((uint)(unchecked((int)(ModPMontyMul(unchecked((uint)(kw)), unchecked((uint)(srctmp[t4 + u])), unchecked((uint)(p)), unchecked((uint)(p0i))))))), unchecked((uint)(p)))));
			srctmp[Gp + u] = unchecked((int)(ModPSub(unchecked((uint)(srctmp[Gp + u])), unchecked((uint)(unchecked((int)(ModPMontyMul(unchecked((uint)(kw)), unchecked((uint)(srctmp[t5 + u])), unchecked((uint)(p)), unchecked((uint)(p0i))))))), unchecked((uint)(p)))));
		}
		Modp_iNTT2(srctmp, Fp, srctmp, t3, logn, p, p0i);
		Modp_iNTT2(srctmp, Gp, srctmp, t3, logn, p, p0i);
		for (u = 0; u < n; u++) {
			srctmp[Fp + u] = ModPNorm(unchecked((uint)(srctmp[Fp + u])), unchecked((uint)(p)));
			srctmp[Gp + u] = ModPNorm(unchecked((uint)(srctmp[Gp + u])), unchecked((uint)(p)));
		}
		return 1;
	}

	/*
	 * Solve the NTRU equation. Returned value is 1 on success, 0 on error.
	 * G can be NULL, in which case that value is computed but not returned.
	 * If any of the coefficients of F and G exceeds lim (in absolute value),
	 * then 0 is returned.
	 */
	private static int SolveNtru(int logn, byte[] srcF, byte[] srcf, byte[] srcg, int lim, int[] srctmp, double[] fprBuf, int[] kBuf) {
		int n;
		int u;
		int ft;
		int gt;
		int Ft;
		int Gt;
		int gm;
		int p;
		int p0i;
		int r;
		int G = 0;
		n = Mkn(logn);
		if (SolveNtruDeepest(logn, srcf, srcg, srctmp) == 0) {
			return 0;
		}
		/*
		 * For logn <= 2, we need to use solve_NTRU_intermediate()
		 * directly, because coefficients are a bit too large and
		 * do not fit the hypotheses in solve_NTRU_binary_depth0().
		 */
		if (logn <= 2) {
			int depth;
			depth = logn;
			while (depth-- > 0) {
				if (SolveNtruIntermediate(logn, srcf, srcg, depth, srctmp, fprBuf, kBuf) == 0) {
					return 0;
				}
			}
		}
		else {
			int depth = logn;
			while (depth-- > 2) {
				if (SolveNtruIntermediate(logn, srcf, srcg, depth, srctmp, fprBuf, kBuf) == 0) {
					return 0;
				}
			}
			if (SolveNtruBinaryDepth1(logn, srcf, srcg, srctmp, fprBuf) == 0) {
				return 0;
			}
			if (SolveNtruBinaryDepth0(logn, srcf, srcg, srctmp, fprBuf) == 0) {
				return 0;
			}
		}
		/*
		 * If no buffer has been provided for G, use a temporary one.
		 */
		//        if (srcG == null)
		//        {
		//            G = 0;
		//            srcG = new byte[n];
		//        }
		byte[] srcG = new byte[n];
		/*
		 * Final F and G are in fk->tmp, one word per coefficient
		 * (signed value over 31 bits).
		 */
		if (poly_big_to_small(srcF, 0, srctmp, 0, lim, logn) == 0 || poly_big_to_small(srcG, G, srctmp, n, lim, logn) == 0) {
			return 0;
		}
		/*
		 * Verify that the NTRU equation is fulfilled. Since all elements
		 * have short lengths, verifying modulo a small prime p works, and
		 * allows using the NTT.
		 *
		 * We put Gt[] first in tmp[], and process it first, so that it does
		 * not overlap with G[] in case we allocated it ourselves.
		 */
		Gt = 0;
		ft = Gt + n;
		gt = ft + n;
		Ft = gt + n;
		gm = Ft + n;
		p = FalconSmallPrimeList.PRIMES[0].p;
		p0i = Modp_ninv31(p);
		ModPMkgm2((uint[])(object)(srctmp), gm, (uint[])(object)(srctmp), 0, logn, unchecked((uint)(FalconSmallPrimeList.PRIMES[0].g)), unchecked((uint)(p)), unchecked((uint)(p0i)));
		for (u = 0; u < n; u++) {
			srctmp[Gt + u] = unchecked((int)(ModPSet((sbyte)srcG[G + u], unchecked((uint)(p)))));
		}
		for (u = 0; u < n; u++) {
			srctmp[ft + u] = unchecked((int)(ModPSet((sbyte)srcf[u], unchecked((uint)(p)))));
			srctmp[gt + u] = unchecked((int)(ModPSet((sbyte)srcg[u], unchecked((uint)(p)))));
			srctmp[Ft + u] = unchecked((int)(ModPSet((sbyte)srcF[u], unchecked((uint)(p)))));
		}
		ModPNtt2((uint[])(object)(srctmp), ft, (uint[])(object)(srctmp), gm, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
		ModPNtt2((uint[])(object)(srctmp), gt, (uint[])(object)(srctmp), gm, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
		ModPNtt2((uint[])(object)(srctmp), Ft, (uint[])(object)(srctmp), gm, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
		ModPNtt2((uint[])(object)(srctmp), Gt, (uint[])(object)(srctmp), gm, logn, unchecked((uint)(p)), unchecked((uint)(p0i)));
		r = unchecked((int)(ModPMontyMul(unchecked((uint)(12289)), unchecked((uint)(1)), unchecked((uint)(p)), unchecked((uint)(p0i)))));
		for (u = 0; u < n; u++) {
			int z;
			z = unchecked((int)(ModPSub(unchecked((uint)(unchecked((int)(ModPMontyMul(unchecked((uint)(srctmp[ft + u])), unchecked((uint)(srctmp[Gt + u])), unchecked((uint)(p)), unchecked((uint)(p0i))))))), unchecked((uint)(unchecked((int)(ModPMontyMul(unchecked((uint)(srctmp[gt + u])), unchecked((uint)(srctmp[Ft + u])), unchecked((uint)(p)), unchecked((uint)(p0i))))))), unchecked((uint)(p)))));
			if (z != r) {
				return 0;
			}
		}
		return 1;
	}

	/*
	 * Generate a random polynomial with a Gaussian distribution. This function
	 * also makes sure that the resultant of the polynomial with phi is odd.
	 */
	private static void poly_small_mkgauss(ShakeDigest rng, byte[] srcf, int logn, byte[] rngBuf8) {
		int n;
		int u;
		int mod2;
		n = Mkn(logn);
		mod2 = 0;
		for (u = 0; u < n; u++) {
			int s;
			for (; ; ) {
				s = mkgauss(rng, logn, rngBuf8);
				/*
				 * We need the coefficient to fit within -127..+127;
				 * realistically, this is always the case except for
				 * the very low degrees (N = 2 or 4), for which there
				 * is no real security anyway.
				 */
				if (s < -127 || s > 127) {
					continue;
				}
				/*
				 * We need the sum of all coefficients to be 1; otherwise,
				 * the resultant of the polynomial with X^N+1 will be even,
				 * and the binary GCD will fail.
				 */
				if (u == n - 1) {
					if ((mod2 ^ (s & 1)) == 0) {
						continue;
					}
				}
				else {
					mod2 ^= (s & 1);
				}
				srcf[u] = (byte)s;
				break;
			}
		}
	}

	/* see falcon.h */
	internal static void KeyGen(ShakeDigest rc, byte[] srcf, byte[] srcg, byte[] srcF, short[] srch, int logn) {
		/*
		 * Algorithm is the following:
		 *
		 *  - Generate f and g with the Gaussian distribution.
		 *
		 *  - If either Res(f,phi) or Res(g,phi) is even, try again.
		 *
		 *  - If ||(f,g)|| is too large, try again.
		 *
		 *  - If ||B~_{f,g}|| is too large, try again.
		 *
		 *  - If f is not invertible mod phi mod q, try again.
		 *
		 *  - Compute h = g/f mod phi mod q.
		 *
		 *  - Solve the NTRU equation fG - gF = q; if the solving fails,
		 *    try again. Usual failure condition is when Res(f,phi)
		 *    and Res(g,phi) are not prime to each other.
		 */
		int n;
		int u;
		int[] itmp;
		//byte[] btmp;
		short[] stmp;
		double[] ftmp;
		int h2;
		int tmp2;
		//SHAKE256 rc;
		n = Mkn(logn);
		//rc = rng;
		/*
		 * Allocate the per-keygen scratch buffers once, outside the
		 * retry loop. Falcon expects ~4 retries on average per keygen
		 * (norm check, b-norm check, NTRU-solve failure can each force
		 * a restart), so a per-retry alloc was 3-4x redundant. None of
		 * these buffers carry state across retries; every retry
		 * overwrites them from scratch.
		 */
		ftmp = new double[3 * n];
		stmp = new short[2 * n];
		itmp = logn > 2 ? new int[28 * n] : new int[28 * n * 3];
		byte[] rngBuf8 = new byte[8];
		/*
		 * Persistent FFT/k scratch threaded through solve_NTRU* so the
		 * recursive solver does not re-allocate rt1..rt5/rt6/k per call.
		 * Sizing rules (max-by-callee, with n meaning the local degree):
		 *   - solve_NTRU_intermediate: 5 regions of size n_depth, used
		 *     as rt1..rt4 (size n) + rt5 (size n/2) + k stored in kBuf;
		 *     needs 4.5 * n_depth doubles. n_depth <= top_n/4 for the
		 *     realistic logn >= 3 path, <= top_n for logn <= 2.
		 *   - solve_NTRU_binary_depth1: rt1..rt5 (size n=top_n/2) + rt6
		 *     (size n/2); needs 5.5 * top_n/2 = 2.75 * top_n.
		 *   - solve_NTRU_binary_depth0: rt1, rt2, rt3 in a single
		 *     double[3*n] (n = top_n); needs 3 * top_n.
		 * Pick 5*n to cover all of the above with headroom.
		 */
		double[] fprBuf = new double[5 * n];
		int[] kBuf = new int[n];
		/*
		 * We need to generate f and g randomly, until we find values
		 * such that the norm of (g,-f), and of the orthogonalized
		 * vector, are satisfying. The orthogonalized vector is:
		 *   (q*adj(f)/(f*adj(f)+g*adj(g)), q*adj(g)/(f*adj(f)+g*adj(g)))
		 * (it is actually the (N+1)-th row of the Gram-Schmidt basis).
		 *
		 * In the binary case, coefficients of f and g are generated
		 * independently of each other, with a discrete Gaussian
		 * distribution of standard deviation 1.17*sqrt(q/(2*N)). Then,
		 * the two vectors have expected norm 1.17*sqrt(q), which is
		 * also our acceptance bound: we require both vectors to be no
		 * larger than that (this will be satisfied about 1/4th of the
		 * time, thus we expect sampling new (f,g) about 4 times for that
		 * step).
		 *
		 * We require that Res(f,phi) and Res(g,phi) are both odd (the
		 * NTRU equation solver requires it).
		 */
		for (; ; ) {
			int rt1;
			int rt2;
			int rt3;
			double bnorm;
			int normf;
			int normg;
			int norm;
			int lim;
			/*
			 * The poly_small_mkgauss() function makes sure
			 * that the sum of coefficients is 1 modulo 2
			 * (i.e. the resultant of the polynomial with phi
			 * will be odd).
			 */
			poly_small_mkgauss(rc, srcf, logn, rngBuf8);
			poly_small_mkgauss(rc, srcg, logn, rngBuf8);
			/*
			 * Verify that all coefficients are within the bounds
			 * defined in max_fg_bits. This is the case with
			 * overwhelming probability; this guarantees that the
			 * key will be encodable with FALCON_COMP_TRIM.
			 */
			lim = 1 << ((sbyte)FalconCodec.max_fg_bits[logn] - 1);
			for (u = 0; u < n; u++) {
				/*
				 * We can use non-CT tests since on any failure
				 * we will discard f and g.
				 */
				if ((sbyte)srcf[u] >= lim || (sbyte)srcf[u] <= -lim || (sbyte)srcg[u] >= lim || (sbyte)srcg[u] <= -lim) {
					lim = -1;
					break;
				}
			}
			if (lim < 0) {
				continue;
			}
			/*
			 * Bound is 1.17*sqrt(q). We compute the squared
			 * norms. With q = 12289, the squared bound is:
			 *   (1.17^2)* 12289 = 16822.4121
			 * Since f and g are integral, the squared norm
			 * of (g,-f) is an integer.
			 */
			normf = poly_small_sqnorm(srcf, logn);
			normg = poly_small_sqnorm(srcg, logn);
			norm = (normf + normg) | -((normf | normg) >>> 31);
			if ((norm & 0xffffffffL) >= 16823L) {
				continue;
			}
			/*
			 * We compute the orthogonalized vector norm.
			 */
			rt1 = 0;
			rt2 = rt1 + n;
			rt3 = rt2 + n;
			poly_small_to_fp(ftmp, rt1, srcf, logn);
			poly_small_to_fp(ftmp, rt2, srcg, logn);
			FalconFft.Fft(ftmp, rt1, logn);
			FalconFft.Fft(ftmp, rt2, logn);
			FalconFft.PolyInvNorm2Fft(ftmp, rt3, ftmp, rt1, ftmp, rt2, logn);
			FalconFft.PolyAdjFft(ftmp, rt1, logn);
			FalconFft.PolyAdjFft(ftmp, rt2, logn);
			FalconFft.PolyMulConst(ftmp, rt1, FprEngine.FprQ, logn);
			FalconFft.PolyMulConst(ftmp, rt2, FprEngine.FprQ, logn);
			FalconFft.PolyMulAutoAdjFft(ftmp, rt1, ftmp, rt3, logn);
			FalconFft.PolyMulAutoAdjFft(ftmp, rt2, ftmp, rt3, logn);
			FalconFft.IFFT(ftmp, rt1, logn);
			FalconFft.IFFT(ftmp, rt2, logn);
			bnorm = FprEngine.FprZero;
			for (u = 0; u < n; u++) {
				bnorm += ftmp[rt1 + u] * ftmp[rt1 + u] + ftmp[rt2 + u] * ftmp[rt2 + u];
			}
			//if (!FPREngine.fpr_lt(bnorm, FPREngine.fpr_bnorm_max))
			if (bnorm >= FprEngine.FprBNormMax) {
				continue;
			}
			/*
			 * Compute public key h = g/f mod X^N+1 mod q. If this
			 * fails, we must restart.
			 */
			if (srch == null) {
				h2 = 0;
				srch = stmp;
				tmp2 = h2 + n;
			}
			else {
				h2 = 0;
				tmp2 = 0;
			}
			if (FalconVrfy.ComputePublic(srch, h2, srcf, srcg, logn, stmp, tmp2) == 0) {
				continue;
			}
			/*
			 * Solve the NTRU equation to get F and G.
			 */
			lim = (1 << ((sbyte)FalconCodec.max_FG_bits[logn] - 1)) - 1;
			if (SolveNtru(logn, srcF, srcf, srcg, lim, itmp, fprBuf, kBuf) == 0) {
				continue;
			}
			/*
			 * Key pair is generated.
			 */
			break;
		}
	}

	private static long ToUnsignedLong(int x) {
		return x & 0xffffffffL;
	}
}
