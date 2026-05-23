# =============================================
# 斐波那契Q-矩阵密码系统 - 完整实现
# =============================================

p = 11
F = GF(p)
sqrt5 = F(4)
phi = (1 + sqrt5) / 2
psi = (1 - sqrt5) / 2

print("=" * 50)
print("第一部分：系统参数设置")
print("=" * 50)
print(f"素数 p = {p}")
print(f"sqrt(5) = {sqrt5}")
print(f"phi = {phi}")
print(f"psi = {psi}")
print(f"验证: phi + psi = {phi + psi}")
print(f"验证: phi * psi = {phi * psi}")

# =============================================

Q = matrix(F, [[1, 1], [1, 0]])
D, P = Q.eigenmatrix_right()
Pinv = P.inverse()

def Q_power(n):
    Dn = matrix(F, [[D[0,0]^n, 0], [0, D[1,1]^n]])
    return P * Dn * Pinv

print("\n" + "=" * 50)
print("第二部分：对角化验证")
print("=" * 50)
print(f"Q = \n{Q}")
print(f"Q^1 = \n{Q_power(1)}")
print(f"Q^2 = \n{Q_power(2)}")
print(f"Q^3 = \n{Q_power(3)}")

# =============================================

def keygen(n_private):
    return Q_power(n_private)

def encrypt(message, pubkey, p):
    F = GF(p)
    m_vec = vector(F, message)
    return m_vec * pubkey

def decrypt(ciphertext, n_private, p):
    F = GF(p)
    Qn = Q_power(n_private)
    Qn_inv = Qn.inverse()
    return ciphertext * Qn_inv

print("\n" + "=" * 50)
print("第三部分：系统加解密测试")
print("=" * 50)

n_private = 6
message = [3, 7]
pubkey = keygen(n_private)

print(f"私钥 n = {n_private}")
print(f"公钥 Q^{n_private} = \n{pubkey}")

ciphertext = encrypt(message, pubkey, p)
print(f"\n原始消息: {message}")
print(f"密文: {ciphertext}")

decrypted = decrypt(ciphertext, n_private, p)
print(f"解密结果: {decrypted}")
print(f"解密成功: {vector(GF(p), message) == decrypted}")

# =============================================

print("\n" + "=" * 50)
print("第四部分：攻击实验")
print("=" * 50)

def attack(pubkey, p, max_n=100):
    F = GF(p)
    F_n = pubkey[0, 1]
    F_n_plus_1 = pubkey[0, 0]
    
    print("从公钥提取: F_n = {}, F_(n+1) = {}".format(F_n, F_n_plus_1))
    
    if F_n != 0:
        ratio = F_n_plus_1 / F_n
        print("F_(n+1) / F_n = {}".format(ratio))
        print("phi = {}".format(phi))
        print("比值等于phi: {}".format(ratio == phi))
    
    for n_guess in range(1, max_n + 1):
        if Q_power(n_guess) == pubkey:
            print("\n[攻击成功] 私钥 n = {} ✓".format(n_guess))
            return n_guess
    print("\n[攻击失败]")
    return None

recovered_n = attack(pubkey, p)

# =============================================

# =============================================
# 第五部分修正：用 Legendre 符号精确判断
# =============================================

print("=" * 50)
print("第五部分（修正）：安全参数分析")
print("=" * 50)

def is_quadratic_residue(a, p):
    """用欧拉判别法判断 a 是否为模 p 的二次剩余"""
    if a % p == 0:
        return True
    # Legendre 符号: a^((p-1)/2) mod p
    return power_mod(a, (p-1)//2, p) == 1

for p_test in [7, 11, 13, 17, 19, 23, 29, 31]:
    if is_quadratic_residue(5, p_test):
        print("p = {:2d}: 不安全 (5是二次剩余)".format(p_test))
    else:
        print("p = {:2d}: 安全   (5是非二次剩余)".format(p_test))

# =============================================

import time
print("\n" + "=" * 50)
print("第六部分：性能测试")
print("=" * 50)

for n_val in [10, 50, 100, 500, 1000]:
    start = time.time()
    Qn = Q_power(n_val)
    elapsed = time.time() - start
    print("n = {:4d}: {:.6f} 秒".format(n_val, elapsed))

print("\n所有实验完成！")
