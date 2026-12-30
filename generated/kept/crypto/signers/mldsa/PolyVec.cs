using System.Diagnostics;

namespace Org.BouncyCastle.Crypto.Signers.MLDsa
{
    partial class PolyVec
    {

        internal Poly this[int index]
        {
            get
            {
                return m_vec[index];
            }
            set
            {
                m_vec[index] = value;
            }
        }

        internal void Add(PolyVec v)
        {
            Debug.Assert(m_vec.Length == v.m_vec.Length);
            for (int i = 0; i < m_vec.Length; ++i)
            {
                m_vec[i].Add(v.m_vec[i]);
            }
        }

        internal void InverseNttToMont()
        {
            for (int i = 0; i < m_vec.Length; ++i)
            {
                m_vec[i].InverseNttToMont();
            }
        }

        internal void Ntt()
        {
            for (int i = 0; i < m_vec.Length; ++i)
            {
                m_vec[i].PolyNtt();
            }
        }
    }
}
