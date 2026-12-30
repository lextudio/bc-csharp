namespace Org.BouncyCastle.Bcpg
{
    partial class Crc24
    {
        private const int Crc24Init = 0x0b704ce;
        private const int Crc24Poly = 0x1864cfb;

        private static readonly int[] Table0, Table8, Table16;

        /// <summary>Add a byte to the checksum.</summary>
        /// <param name="b">The byte.</param>
        public void Update(byte b)
        {
            int index = (b ^ (crc >> 16)) & 255;
            crc = (crc << 8) ^ Table0[index];
        }
    }
}
