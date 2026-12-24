module lfsr16 (
  input             clk,
  input             rst,
  input             en,
  input      [15:0] seed,
  output reg [15:0] q
);
  wire fb = q[15] ^ q[13] ^ q[12] ^ q[10];

  always @(posedge clk) begin
    if (rst)
      q <= (seed == 16'h0000) ? 16'hACE1 : seed;
    else if (en)
      q <= {q[14:0], fb};
  end
endmodule
