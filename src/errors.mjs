// 纯叶子模块：两类可区分的错误。零内部 import。
//
// UsageError  → CLI 退出 2（参数 / 输入文件 / JSON 形状问题）
// PolicyError → CLI 退出 2（策略结构不合法：未知字段、枚举值不对、TTL 不是正整数）
//
// 机器码一律走 ERR_USAGE / ERR_POLICY，不复用 IDPxxx 规则码命名空间（铁律 148）。

export class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
    this.code = 'ERR_USAGE';
  }
}

export class PolicyError extends Error {
  constructor(message) {
    super(message);
    this.name = 'PolicyError';
    this.code = 'ERR_POLICY';
  }
}
