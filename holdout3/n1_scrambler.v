module scrambler (
  input            clk,
  input            rst,
  input            en,
  input      [7:0] din,
  output reg [7:0] dout
);
  reg [14:0] lfsr;
  integer    k;
  reg [14:0] s;
  reg [7:0]  ks;

  always @(*) begin
    s = lfsr;
    for (k = 0; k < 8; k = k + 1) begin
      ks[k] = s[14] ^ s[13];
      s = {s[13:0], s[14] ^ s[13]};
    end
  end

  always @(posedge clk) begin
    if (rst) begin
      lfsr <= 15'h7FFF;
      dout <= 8'h00;
    end else if (en) begin
      dout <= din ^ ks ^ 8'h5A;
      lfsr <= s;
    end
  end
endmodule
