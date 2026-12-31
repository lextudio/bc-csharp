namespace Org.BouncyCastle.Pqc.Crypto.Ntruplus;

using Org.BouncyCastle.Sharpen;

public partial class NtruPlusParameters {
	private static readonly short[] zetas768 = new short[] { unchecked((short)(-147)), unchecked((short)(-1033)), unchecked((short)(-682)), unchecked((short)(-248)), unchecked((short)(-708)), 682, 1, unchecked((short)(-722)), unchecked((short)(-723)), unchecked((short)(-257)), unchecked((short)(-1124)), unchecked((short)(-867)), unchecked((short)(-256)), 1484, 1262, unchecked((short)(-1590)), 1611, 222, 1164, unchecked((short)(-1346)), 1716, unchecked((short)(-1521)), unchecked((short)(-357)), 395, unchecked((short)(-455)), 639, 502, 655, unchecked((short)(-699)), 541, 95, unchecked((short)(-1577)), unchecked((short)(-1241)), 550, unchecked((short)(-44)), 39, unchecked((short)(-820)), unchecked((short)(-216)), unchecked((short)(-121)), unchecked((short)(-757)), unchecked((short)(-348)), 937, 893, 387, unchecked((short)(-603)), 1713, unchecked((short)(-1105)), 1058, 1449, 837, 901, 1637, unchecked((short)(-569)), unchecked((short)(-1617)), unchecked((short)(-1530)), 1199, 50, unchecked((short)(-830)), unchecked((short)(-625)), 4, 176, unchecked((short)(-156)), 1257, unchecked((short)(-1507)), unchecked((short)(-380)), unchecked((short)(-606)), 1293, 661, 1428, unchecked((short)(-1580)), unchecked((short)(-565)), unchecked((short)(-992)), 548, unchecked((short)(-800)), 64, unchecked((short)(-371)), 961, 641, 87, 630, 675, unchecked((short)(-834)), 205, 54, unchecked((short)(-1081)), 1351, 1413, unchecked((short)(-1331)), unchecked((short)(-1673)), unchecked((short)(-1267)), unchecked((short)(-1558)), 281, unchecked((short)(-1464)), unchecked((short)(-588)), 1015, 436, 223, 1138, unchecked((short)(-1059)), unchecked((short)(-397)), unchecked((short)(-183)), 1655, 559, unchecked((short)(-1674)), 277, 933, 1723, 437, unchecked((short)(-1514)), 242, 1640, 432, unchecked((short)(-1583)), 696, 774, 1671, 927, 514, 512, 489, 297, 601, 1473, 1130, 1322, 871, 760, 1212, unchecked((short)(-312)), unchecked((short)(-352)), 443, 943, 8, 1250, unchecked((short)(-100)), 1660, unchecked((short)(-31)), 1206, unchecked((short)(-1341)), unchecked((short)(-1247)), 444, 235, 1364, unchecked((short)(-1209)), 361, 230, 673, 582, 1409, 1501, 1401, 251, 1022, unchecked((short)(-1063)), 1053, 1188, 417, unchecked((short)(-1391)), unchecked((short)(-27)), unchecked((short)(-1626)), 1685, unchecked((short)(-315)), 1408, unchecked((short)(-1248)), 400, 274, unchecked((short)(-1543)), 32, unchecked((short)(-1550)), 1531, unchecked((short)(-1367)), unchecked((short)(-124)), 1458, 1379, unchecked((short)(-940)), unchecked((short)(-1681)), 22, 1709, unchecked((short)(-275)), 1108, 354, unchecked((short)(-1728)), unchecked((short)(-968)), 858, 1221, unchecked((short)(-218)), 294, unchecked((short)(-732)), unchecked((short)(-1095)), 892, 1588, unchecked((short)(-779)) };

	private static readonly short[] zetas864_1152 = new short[] { unchecked((short)(-147)), unchecked((short)(-1033)), unchecked((short)(-1265)), 708, 460, 1265, unchecked((short)(-467)), 727, 556, 1307, unchecked((short)(-773)), unchecked((short)(-161)), 1200, unchecked((short)(-1612)), 570, 1529, 1135, unchecked((short)(-556)), 1120, 298, unchecked((short)(-822)), unchecked((short)(-1556)), unchecked((short)(-93)), 1463, 532, unchecked((short)(-377)), unchecked((short)(-909)), 58, unchecked((short)(-392)), unchecked((short)(-450)), 1722, 1236, unchecked((short)(-486)), unchecked((short)(-491)), unchecked((short)(-1569)), unchecked((short)(-1078)), 36, 1289, unchecked((short)(-1443)), 1628, 1664, unchecked((short)(-725)), unchecked((short)(-952)), 99, unchecked((short)(-1020)), 353, unchecked((short)(-599)), 1119, 592, 839, 1622, 652, 1244, unchecked((short)(-783)), unchecked((short)(-1085)), unchecked((short)(-726)), 566, unchecked((short)(-284)), unchecked((short)(-1369)), unchecked((short)(-1292)), 268, unchecked((short)(-391)), 781, unchecked((short)(-172)), 96, unchecked((short)(-1172)), 211, 737, 473, unchecked((short)(-445)), unchecked((short)(-234)), 264, unchecked((short)(-1536)), 1467, unchecked((short)(-676)), unchecked((short)(-1542)), unchecked((short)(-170)), 635, unchecked((short)(-705)), unchecked((short)(-1332)), unchecked((short)(-658)), 831, unchecked((short)(-1712)), 1311, 1488, unchecked((short)(-881)), 1087, unchecked((short)(-1315)), 1245, unchecked((short)(-75)), 791, unchecked((short)(-6)), unchecked((short)(-875)), unchecked((short)(-697)), unchecked((short)(-70)), unchecked((short)(-1162)), 287, unchecked((short)(-767)), unchecked((short)(-945)), 1598, unchecked((short)(-882)), 1261, 206, 654, unchecked((short)(-1421)), unchecked((short)(-81)), 716, unchecked((short)(-1251)), 838, unchecked((short)(-1300)), 1035, unchecked((short)(-104)), 966, unchecked((short)(-558)), unchecked((short)(-61)), unchecked((short)(-1704)), 404, unchecked((short)(-899)), 862, unchecked((short)(-1593)), unchecked((short)(-1460)), unchecked((short)(-37)), 1266, 965, unchecked((short)(-1584)), unchecked((short)(-1404)), unchecked((short)(-265)), unchecked((short)(-942)), 905, 1195, unchecked((short)(-619)), 787, 118, 576, 286, unchecked((short)(-1475)), unchecked((short)(-194)), 928, 1229, unchecked((short)(-1032)), 1608, 1111, unchecked((short)(-1669)), 642, unchecked((short)(-1323)), 163, 309, 981, unchecked((short)(-557)), unchecked((short)(-258)), 232, unchecked((short)(-1680)), unchecked((short)(-1657)), unchecked((short)(-1233)), 144, 1699, 311, unchecked((short)(-1060)), 578, 1298, unchecked((short)(-403)), 1607, 1074, unchecked((short)(-148)), 447, unchecked((short)(-1568)), 1142, unchecked((short)(-402)), unchecked((short)(-1412)), unchecked((short)(-623)), 855, 365, unchecked((short)(-98)), unchecked((short)(-244)), 407, 1225, 416, 683, unchecked((short)(-105)), 1714, unchecked((short)(-1019)), 1061, 1163, 638, 798, 1493, unchecked((short)(-351)), 396, unchecked((short)(-542)), unchecked((short)(-9)), 1616, unchecked((short)(-139)), unchecked((short)(-987)), unchecked((short)(-482)), 889, 238, unchecked((short)(-1513)), 466, unchecked((short)(-1089)), unchecked((short)(-101)), 849, unchecked((short)(-426)), 1589, 1487, 671, 1459, unchecked((short)(-776)), 255, unchecked((short)(-1014)), 1144, 472, unchecked((short)(-1153)), unchecked((short)(-325)), 1519, unchecked((short)(-26)), unchecked((short)(-1123)), 324, 1230, 1547, unchecked((short)(-593)), unchecked((short)(-428)), 1192, 1072, unchecked((short)(-1564)), 688, unchecked((short)(-333)), 1023, unchecked((short)(-1686)), 841, 824, unchecked((short)(-71)), 1587, 522, unchecked((short)(-323)), 1148, 389, 1231, 384, 1343, 169, 628, unchecked((short)(-1329)), unchecked((short)(-1056)), unchecked((short)(-936)), 24, unchecked((short)(-293)), 1523, unchecked((short)(-300)), unchecked((short)(-1654)), 891, unchecked((short)(-962)), unchecked((short)(-67)), 179, unchecked((short)(-1177)), 844, unchecked((short)(-509)), unchecked((short)(-1677)), unchecked((short)(-1565)), unchecked((short)(-549)), unchecked((short)(-1508)), 1191, unchecked((short)(-280)), unchecked((short)(-43)), 669, unchecked((short)(-746)), 753, 770, unchecked((short)(-1046)), 1711, 1438, 690, 1083, 1062, 1727, unchecked((short)(-883)), 553, 1670, 66, 825, unchecked((short)(-133)), unchecked((short)(-1586)), 637, unchecked((short)(-680)), unchecked((short)(-917)), 644, unchecked((short)(-372)), unchecked((short)(-1193)), unchecked((short)(-1136)) };

	// Parameter sets for different security levels
	public static readonly NtruPlusParameters ntruplus_kem_768 = new NtruPlusParameters("NTRU+KEM768", 768, 1152, 4, 64, 96, zetas768);

	public static readonly NtruPlusParameters ntruplus_kem_864 = new NtruPlusParameters("NTRU+KEM864", 864, 1296, 3, 24, 144, zetas864_1152);

	public static readonly NtruPlusParameters ntruplus_kem_1152 = new NtruPlusParameters("NTRU+KEM1152", 1152, 1728, 4, 32, 144, zetas864_1152);

	// Instance fields
	private readonly string name;

	private readonly int n;

	// NTRUPLUS_N
	private readonly int publicKeyBytes;

	// NTRUPLUS_PUBLICKEYBYTES
	private readonly int secretKeyBytes;

	// NTRUPLUS_SECRETKEYBYTES
	private readonly int minStep;

	private readonly int baseStep;

	private readonly int zetasOffset;

	private readonly short[] zetas;

	private NtruPlusParameters(string name, int n, int publicKeyBytes, int minStep, int baseStep, int zetasOffset, short[] zetas) {
		this.name = name;
		this.n = n;
		this.publicKeyBytes = publicKeyBytes;
		this.secretKeyBytes = (publicKeyBytes << 1) + 32;
		this.minStep = minStep;
		this.baseStep = baseStep;
		this.zetasOffset = zetasOffset;
		this.zetas = zetas;
	}

	// Getters for all parameters
	public virtual string Name {
		get {
			return name;
		}
	}

	public virtual int N {
		get {
			return n;
		}
	}

	public virtual int SsBytes {
		get {
			return 32;
		}
	}

	public virtual int PublicKeyBytes {
		get {
			return publicKeyBytes;
		}
	}

	public virtual int SecretKeyBytes {
		get {
			return secretKeyBytes;
		}
	}

	public virtual int CiphertextBytes {
		get {
			return publicKeyBytes;
		}
	}

	public virtual short[] Zetas {
		get {
			return zetas;
		}
	}

	internal virtual int GetBaseStep() {
		return baseStep;
	}

	internal virtual int GetMinStep() {
		return minStep;
	}

	internal virtual int GetZetasOffset() {
		return zetasOffset;
	}
}
