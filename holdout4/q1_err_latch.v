module err_latch (
  input        clk,
  input        rst,
  input        parity_err,
  input        overflow,
  output reg   err_sticky,
  output       irq
);
  always @(posedge clk) begin
    if (rst)
      err_sticky <= 1'b0;
    else if (parity_err || overflow)
      err_sticky <= 1'b1;
  end

  assign irq = err_sticky;
endmodule
